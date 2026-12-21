"""Versioned policy model, YAML loading, and deterministic policy evaluation."""

from __future__ import annotations

import copy
import fnmatch
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from engine.expressions import MISSING, ExpressionError, evaluate_condition, validate_expression
from engine.serialization import REDACTED, hash_json, mask_email, mask_phone, sha256_text
from engine.sql_analysis import analyze_sql
from engine.timeutil import ensure_utc

Effect = Literal["allow", "modify", "require_approval", "deny"]

EFFECT_RANK: dict[str, int] = {
    "allow": 0,
    "modify": 1,
    "require_approval": 2,
    "deny": 3,
}

MAX_POLICY_BYTES = 131_072
MAX_RULES = 500

_DURATION_RE = re.compile(r"^\s*(\d+)\s*([smhdSMHD])\s*$")
_DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_ROLE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class PolicyValidationError(ValueError):
    """Raised when a policy document is invalid or unsafe."""


def stricter(first: Effect, second: Effect) -> Effect:
    """Return the stricter of two effects."""
    return first if EFFECT_RANK[first] >= EFFECT_RANK[second] else second


def parse_duration(value: str) -> int:
    """Parse a compact duration such as ``4h`` or ``30m`` into seconds."""
    if not isinstance(value, str):
        raise ValueError("duration must be a string like '4h'")
    match = _DURATION_RE.match(value)
    if not match:
        raise ValueError("duration must look like 30s, 15m, 4h or 1d")
    seconds = int(match.group(1)) * _DURATION_UNITS[match.group(2).lower()]
    if seconds <= 0 or seconds > 30 * 86_400:
        raise ValueError("duration must be between 1s and 30d")
    return seconds


def _normalize_duration(value: str) -> str:
    parse_duration(value)
    return value.strip().lower()


def _validate_args_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("args."):
        raise ValueError("path must start with 'args.'")
    parts = path.split(".")
    if len(parts) < 2 or len(parts) > 12:
        raise ValueError("path must have between 1 and 11 segments after 'args.'")
    for segment in parts:
        if not _PATH_SEGMENT_RE.match(segment) or segment.startswith("_"):
            raise ValueError(f"invalid path segment '{segment}'")
    return path


def _normalize_roles(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("approvers must be a list of role names")
    roles: list[str] = []
    for item in value:
        role = str(item).strip().lower()
        if not _ROLE_RE.match(role):
            raise ValueError(f"invalid role name '{item}'")
        if role not in roles:
            roles.append(role)
    return roles


def _format_validation_error(exc: ValidationError) -> str:
    parts: list[str] = []
    for error in exc.errors()[:12]:
        location = ".".join(str(part) for part in error.get("loc", ())) or "policy"
        parts.append(f"{location}: {error.get('msg', 'invalid value')}")
    suffix = " (more errors omitted)" if len(exc.errors()) > 12 else ""
    return "; ".join(parts) + suffix


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RateLimit(_StrictModel):
    max: int = Field(ge=1, le=1_000_000)
    window: str = "1h"
    on_exceed: Literal["require_approval", "deny"] = "require_approval"
    scope: Literal["agent", "tenant"] = "agent"

    @field_validator("window")
    @classmethod
    def _window(cls, value: str) -> str:
        return _normalize_duration(value)


class BudgetLimit(_StrictModel):
    field: str = "args.amount"
    max: float = Field(gt=0, le=1e15)
    window: str = "1d"
    on_exceed: Literal["require_approval", "deny"] = "require_approval"
    scope: Literal["agent", "tenant"] = "agent"

    @field_validator("window")
    @classmethod
    def _window(cls, value: str) -> str:
        return _normalize_duration(value)

    @field_validator("field")
    @classmethod
    def _field_path(cls, value: str) -> str:
        return _validate_args_path(value)


class Limits(_StrictModel):
    rate: RateLimit | None = None
    budget: BudgetLimit | None = None


class Modification(_StrictModel):
    path: str
    op: Literal["set", "redact", "mask_email", "mask_phone"]
    value: Any = None

    @model_validator(mode="before")
    @classmethod
    def _set_requires_value(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("op") == "set" and "value" not in data:
            raise ValueError("modifications with op 'set' require a value")
        return data

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        return _validate_args_path(value)


class Rule(_StrictModel):
    id: str
    tool: str = Field(min_length=1, max_length=120)
    when: str = "true"
    effect: Effect
    description: str | None = Field(default=None, max_length=500)
    approvers: list[str] = Field(default_factory=list)
    expires_in: str = "24h"
    risk_judge: bool = False
    limits: Limits | None = None
    modifications: list[Modification] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not _RULE_ID_RE.match(value):
            raise ValueError("rule id must match ^[a-z0-9][a-z0-9_-]{0,63}$")
        return value

    @field_validator("tool")
    @classmethod
    def _tool(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("tool must not be empty")
        return stripped

    @field_validator("when")
    @classmethod
    def _when(cls, value: str) -> str:
        try:
            validate_expression(value)
        except ExpressionError as exc:
            raise ValueError(str(exc)) from exc
        return value

    @field_validator("description")
    @classmethod
    def _description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None

    @field_validator("approvers")
    @classmethod
    def _approvers(cls, value: list[str]) -> list[str]:
        return _normalize_roles(value)

    @field_validator("expires_in")
    @classmethod
    def _expires_in(cls, value: str) -> str:
        return _normalize_duration(value)

    @field_validator("modifications")
    @classmethod
    def _too_many_modifications(cls, value: list[Modification]) -> list[Modification]:
        if len(value) > 50:
            raise ValueError("at most 50 modifications are allowed per rule")
        return value

    @model_validator(mode="after")
    def _validate_rule(self) -> Rule:
        if self.effect == "require_approval" and not self.approvers:
            raise ValueError("approvers is required when effect is require_approval")
        if self.effect == "modify" and not self.modifications:
            raise ValueError("modifications is required when effect is modify")
        if self.modifications and self.effect != "modify":
            raise ValueError("modifications are only allowed on rules with effect 'modify'")
        if self.limits is not None:
            for limit in (self.limits.rate, self.limits.budget):
                if limit is not None and limit.on_exceed == "require_approval" and not self.approvers:
                    raise ValueError(
                        "approvers is required when a limit can escalate to require_approval"
                    )
        return self


class RiskJudgePolicy(_StrictModel):
    enabled: bool = True
    approval_threshold: float = Field(default=0.6, ge=0.0, le=1.0)
    deny_threshold: float = Field(default=0.9, ge=0.0, le=1.0)
    approvers: list[str] = Field(default_factory=lambda: ["security_engineer"])
    expires_in: str = "4h"

    @field_validator("approvers")
    @classmethod
    def _approvers(cls, value: list[str]) -> list[str]:
        return _normalize_roles(value)

    @field_validator("expires_in")
    @classmethod
    def _expires_in(cls, value: str) -> str:
        return _normalize_duration(value)

    @model_validator(mode="after")
    def _thresholds(self) -> RiskJudgePolicy:
        if self.deny_threshold < self.approval_threshold:
            raise ValueError("deny_threshold must be greater than or equal to approval_threshold")
        return self


class Policy(_StrictModel):
    version: int | None = Field(default=None, ge=1, le=10_000_000)
    default: Literal["deny"] = "deny"
    risk_judge: RiskJudgePolicy = Field(default_factory=RiskJudgePolicy)
    rules: list[Rule] = Field(default_factory=list)

    @field_validator("rules")
    @classmethod
    def _too_many_rules(cls, value: list[Rule]) -> list[Rule]:
        if len(value) > MAX_RULES:
            raise ValueError(f"at most {MAX_RULES} rules are allowed")
        return value

    @model_validator(mode="after")
    def _validate_policy(self) -> Policy:
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(f"duplicate rule id '{rule.id}'")
            seen.add(rule.id)
        uses_judge = any(rule.risk_judge for rule in self.rules)
        if uses_judge and not self.risk_judge.enabled:
            raise ValueError("a rule uses risk_judge but risk_judge.enabled is false")
        if uses_judge and not self.risk_judge.approvers:
            raise ValueError("risk_judge.approvers must not be empty when a rule uses risk_judge")
        return self


# ---------------------------------------------------------------------------
# YAML loading and dumping
# ---------------------------------------------------------------------------


class _UniqueKeyLoader(yaml.SafeLoader):
    """PyYAML SafeLoader that rejects duplicate keys instead of silently dropping data."""


def _construct_mapping(
    loader: _UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            hash(key)
        except TypeError as exc:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "found an unhashable key",
                key_node.start_mark,
            ) from exc
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
)


def load_policy_yaml(text: str) -> Policy:
    """Parse and validate a YAML policy document."""
    if not isinstance(text, str) or not text.strip():
        raise PolicyValidationError("policy YAML must be a non-empty string")
    if len(text.encode("utf-8")) > MAX_POLICY_BYTES:
        raise PolicyValidationError(f"policy YAML exceeds {MAX_POLICY_BYTES} bytes")
    try:
        raw = yaml.load(text, Loader=_UniqueKeyLoader)
    except yaml.YAMLError as exc:
        problem = ""
        if isinstance(exc, yaml.MarkedYAMLError):
            problem = exc.problem or exc.context or ""
        raise PolicyValidationError(f"invalid YAML: {problem or str(exc).splitlines()[0]}") from exc
    if not isinstance(raw, dict):
        raise PolicyValidationError("policy must be a YAML mapping")
    try:
        return Policy.model_validate(raw)
    except ValidationError as exc:
        raise PolicyValidationError(_format_validation_error(exc)) from exc


def canonical_policy_yaml(policy: Policy, version: int) -> str:
    """Serialize a validated policy with the server-assigned version first."""
    data = policy.model_dump(mode="json", exclude_none=True)
    ordered: dict[str, Any] = {"version": version}
    for key, value in data.items():
        if key != "version":
            ordered[key] = value
    return yaml.safe_dump(ordered, sort_keys=False, allow_unicode=True, width=100)


def policy_body_hash(body: str) -> str:
    return sha256_text(body)


# ---------------------------------------------------------------------------
# Usage / budget accounting
# ---------------------------------------------------------------------------


class UsageProvider(Protocol):
    """Read-side interface used by policy evaluation for rate and budget limits."""

    def rate_count(
        self,
        *,
        tenant_id: str,
        rule_id: str,
        agent_id: str | None,
        since: datetime,
        until: datetime,
        exclude_call_id: str | None = None,
    ) -> int: ...

    def budget_sum(
        self,
        *,
        tenant_id: str,
        rule_id: str,
        agent_id: str | None,
        since: datetime,
        until: datetime,
        exclude_call_id: str | None = None,
    ) -> float: ...


class NullUsageProvider:
    """A provider that knows about no prior usage."""

    def rate_count(self, **_: Any) -> int:
        return 0

    def budget_sum(self, **_: Any) -> float:
        return 0.0


@dataclass
class InMemoryUsageProvider:
    """Usage provider used by policy simulation and tests.

    Entries are plain dicts with ``rule_id``, ``agent_id``, ``amount``,
    ``created_at`` and optional ``call_id``. ``agent_id`` on a query is the
    scope filter: an id for agent-scoped limits, or ``None`` for tenant-wide
    limits.
    """

    entries: list[dict[str, Any]] = field(default_factory=list)

    def record(
        self,
        usage_entries: list[dict[str, Any]],
        *,
        tenant_id: str,
        agent_id: str,
        created_at: datetime,
        call_id: str | None = None,
    ) -> None:
        timestamp = ensure_utc(created_at)
        for entry in usage_entries:
            self.entries.append(
                {
                    "tenant_id": tenant_id,
                    "rule_id": entry["rule_id"],
                    "agent_id": agent_id,
                    "amount": entry.get("amount"),
                    "created_at": timestamp,
                    "call_id": call_id,
                }
            )

    def clear(self) -> None:
        self.entries.clear()

    def _matching(
        self,
        *,
        tenant_id: str,
        rule_id: str,
        agent_id: str | None,
        since: datetime,
        until: datetime,
        exclude_call_id: str | None,
    ) -> list[dict[str, Any]]:
        lower = ensure_utc(since)
        upper = ensure_utc(until)
        result = []
        for entry in self.entries:
            if entry.get("tenant_id") != tenant_id or entry["rule_id"] != rule_id:
                continue
            if agent_id is not None and entry["agent_id"] != agent_id:
                continue
            if exclude_call_id is not None and entry.get("call_id") == exclude_call_id:
                continue
            created = entry["created_at"]
            if lower <= created <= upper:
                result.append(entry)
        return result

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
        return len(
            self._matching(
                tenant_id=tenant_id,
                rule_id=rule_id,
                agent_id=agent_id,
                since=since,
                until=until,
                exclude_call_id=exclude_call_id,
            )
        )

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
        total = 0.0
        for entry in self._matching(
            tenant_id=tenant_id,
            rule_id=rule_id,
            agent_id=agent_id,
            since=since,
            until=until,
            exclude_call_id=exclude_call_id,
        ):
            amount = entry.get("amount")
            if isinstance(amount, (int, float)) and not isinstance(amount, bool):
                total += float(amount)
        return total


def window_start(window: str, now: datetime, *, calendar_day: bool = False) -> datetime:
    """Compute the inclusive start of a rate/budget window.

    Budgets with a ``1d`` window use the UTC calendar day so "daily budget"
    means what people expect. Everything else is a rolling window ending at
    ``now``.
    """
    current = ensure_utc(now)
    if calendar_day and window.strip().lower() == "1d":
        return current.replace(hour=0, minute=0, second=0, microsecond=0)
    return current - timedelta(seconds=parse_duration(window))


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def build_sql_env(args: Mapping[str, Any] | None) -> dict[str, Any]:
    """Analyze ``args['sql']`` when present; otherwise return an invalid analysis."""
    sql_value = args.get("sql") if isinstance(args, Mapping) else None
    if isinstance(sql_value, str):
        return analyze_sql(sql_value)
    return analyze_sql("")


def get_args_path(args: Any, dotted_path: str) -> Any:
    current = args
    for part in dotted_path.split(".")[1:]:
        if not isinstance(current, Mapping) or part not in current:
            return MISSING
        current = current[part]
    return current


def set_args_path(args: dict[str, Any], dotted_path: str, value: Any) -> None:
    parts = dotted_path.split(".")[1:]
    current = args
    for part in parts[:-1]:
        child = current.get(part)
        if not isinstance(child, dict):
            child = {}
            current[part] = child
        current = child
    current[parts[-1]] = value


def _budget_amount(raw_args: Mapping[str, Any], field_path: str) -> float | None:
    value = get_args_path(raw_args, field_path)
    if value is MISSING or isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    amount = float(value)
    if not math.isfinite(amount) or amount < 0:
        return None
    return amount


_MASKERS = {"mask_email": mask_email, "mask_phone": mask_phone}


def apply_modification(args: dict[str, Any], modification: Modification) -> bool:
    """Apply one modification in place. Returns False when a masked path is absent."""
    parts = modification.path.split(".")[1:]
    current: Any = args
    for part in parts[:-1]:
        child = current.get(part)
        if not isinstance(child, dict):
            if modification.op == "set":
                child = {}
                current[part] = child
            else:
                return False
        current = child
    leaf = parts[-1]
    if modification.op == "set":
        current[leaf] = copy.deepcopy(modification.value)
        return True
    if leaf not in current:
        return False
    if modification.op == "redact":
        current[leaf] = REDACTED
        return True
    masker = _MASKERS.get(modification.op)
    if masker is None:
        return False
    current[leaf] = masker(current[leaf])
    return True


def tool_matches(pattern: str, tool_name: str) -> bool:
    """Exact tool names, ``*`` and shell-style wildcards like ``payments.*``."""
    return fnmatch.fnmatchcase(tool_name, pattern)


@dataclass
class EvaluationResult:
    policy_version: int | None
    decision: Effect
    reason: str
    rule_id: str | None
    matched_rules: list[dict[str, Any]]
    approvers: list[str]
    expires_in_seconds: int | None
    needs_risk_judge: bool
    judge_config: dict[str, Any]
    effective_args: dict[str, Any]
    effective_args_hash: str
    modifications: list[dict[str, Any]]
    usage_entries: list[dict[str, Any]]


def _rule_reason(rule: Rule, effective: Effect, limit_messages: list[str]) -> str:
    base = rule.description or {
        "allow": f"Allowed by rule '{rule.id}'",
        "modify": f"Modified by rule '{rule.id}'",
        "require_approval": f"Approval required by rule '{rule.id}'",
        "deny": f"Blocked by rule '{rule.id}'",
    }[effective]
    if limit_messages:
        detail = "; ".join(limit_messages)
        return f"{detail} — {base}" if rule.description else detail
    return base


def _judge_config(policy: Policy) -> dict[str, Any]:
    judge = policy.risk_judge
    return {
        "enabled": judge.enabled,
        "approval_threshold": judge.approval_threshold,
        "deny_threshold": judge.deny_threshold,
        "approvers": list(judge.approvers),
        "expires_in": judge.expires_in,
        "expires_in_seconds": parse_duration(judge.expires_in),
    }


def _empty_judge_config() -> dict[str, Any]:
    return {
        "enabled": False,
        "approval_threshold": 0.6,
        "deny_threshold": 0.9,
        "approvers": [],
        "expires_in": "4h",
        "expires_in_seconds": 14_400,
    }


def evaluate_policy(
    policy: Policy | None,
    *,
    tenant_id: str,
    raw_args: Mapping[str, Any],
    env: Mapping[str, Any],
    usage_provider: UsageProvider,
    agent_id: str,
    now: datetime,
    exclude_call_id: str | None = None,
    policy_version: int | None = None,
) -> EvaluationResult:
    """Evaluate every matching rule and return the strictest combined outcome.

    Rate/budget limits are checked against *prior* usage. The current call is
    not counted yet unless ``exclude_call_id`` is supplied (used after approval,
    when this call already holds a reservation).
    """
    args = copy.deepcopy(dict(raw_args))
    args_hash = hash_json(args)
    tool_name = str(env.get("tool") or "")
    timestamp = ensure_utc(now)

    if policy is None:
        return EvaluationResult(
            policy_version=None,
            decision="deny",
            reason="No active policy configured; default deny",
            rule_id=None,
            matched_rules=[],
            approvers=[],
            expires_in_seconds=None,
            needs_risk_judge=False,
            judge_config=_empty_judge_config(),
            effective_args=args,
            effective_args_hash=args_hash,
            modifications=[],
            usage_entries=[],
        )

    version = policy_version if policy_version is not None else policy.version
    eval_env = dict(env)
    eval_env["args"] = args
    eval_env["tool"] = tool_name
    sql_env = eval_env.get("sql")
    eval_env["sql"] = sql_env if isinstance(sql_env, dict) else build_sql_env(args)

    matched_models: list[Rule] = []
    matched_rules: list[dict[str, Any]] = []
    outcomes: list[tuple[Rule, Effect, str]] = []

    for rule in policy.rules:
        if not tool_matches(rule.tool, tool_name):
            continue
        if not evaluate_condition(rule.when, eval_env):
            continue

        matched_models.append(rule)
        effective: Effect = rule.effect
        exceeded: list[dict[str, Any]] = []
        limit_messages: list[str] = []

        if rule.limits is not None and rule.effect != "deny":
            rate = rule.limits.rate
            if rate is not None:
                scope_agent = agent_id if rate.scope == "agent" else None
                since = window_start(rate.window, timestamp, calendar_day=False)
                count = usage_provider.rate_count(
                    tenant_id=tenant_id,
                    rule_id=rule.id,
                    agent_id=scope_agent,
                    since=since,
                    until=timestamp,
                    exclude_call_id=exclude_call_id,
                )
                if count + 1 > rate.max:
                    escalated: Effect = rate.on_exceed
                    effective = stricter(effective, escalated)
                    exceeded.append(
                        {
                            "type": "rate",
                            "observed": count,
                            "would_be": count + 1,
                            "max": rate.max,
                            "window": rate.window,
                            "scope": rate.scope,
                            "on_exceed": rate.on_exceed,
                        }
                    )
                    limit_messages.append(
                        f"Rate limit exceeded for rule '{rule.id}' "
                        f"({count} in {rate.window}, max {rate.max})"
                    )

            budget = rule.limits.budget
            if budget is not None:
                scope_agent = agent_id if budget.scope == "agent" else None
                since = window_start(budget.window, timestamp, calendar_day=True)
                amount = _budget_amount(args, budget.field)
                if amount is None:
                    escalated = budget.on_exceed
                    effective = stricter(effective, escalated)
                    exceeded.append(
                        {
                            "type": "budget",
                            "error": "budget field is missing or not a non-negative number",
                            "field": budget.field,
                            "max": budget.max,
                            "window": budget.window,
                            "scope": budget.scope,
                            "on_exceed": budget.on_exceed,
                        }
                    )
                    limit_messages.append(
                        f"Budget field '{budget.field}' is missing or invalid for rule '{rule.id}'"
                    )
                else:
                    spent = usage_provider.budget_sum(
                        tenant_id=tenant_id,
                        rule_id=rule.id,
                        agent_id=scope_agent,
                        since=since,
                        until=timestamp,
                        exclude_call_id=exclude_call_id,
                    )
                    if spent + amount > budget.max:
                        escalated = budget.on_exceed
                        effective = stricter(effective, escalated)
                        exceeded.append(
                            {
                                "type": "budget",
                                "spent": spent,
                                "amount": amount,
                                "projected": spent + amount,
                                "max": budget.max,
                                "window": budget.window,
                                "scope": budget.scope,
                                "on_exceed": budget.on_exceed,
                            }
                        )
                        limit_messages.append(
                            f"Budget exceeded for rule '{rule.id}' "
                            f"({spent + amount:g} > {budget.max:g} over {budget.window})"
                        )

        reason = _rule_reason(rule, effective, limit_messages)
        matched_rules.append(
            {
                "rule_id": rule.id,
                "base_effect": rule.effect,
                "effect": effective,
                "reason": reason,
                "approvers": list(rule.approvers),
                "expires_in": rule.expires_in,
                "limits_exceeded": exceeded,
            }
        )
        outcomes.append((rule, effective, reason))

    if not outcomes:
        return EvaluationResult(
            policy_version=version,
            decision="deny",
            reason="No policy rule matched; default deny",
            rule_id=None,
            matched_rules=[],
            approvers=[],
            expires_in_seconds=None,
            needs_risk_judge=False,
            judge_config=_judge_config(policy),
            effective_args=args,
            effective_args_hash=args_hash,
            modifications=[],
            usage_entries=[],
        )

    strictest_rank = max(EFFECT_RANK[effect] for _, effect, _ in outcomes)
    selected_rule, decision, reason = next(
        item for item in outcomes if EFFECT_RANK[item[1]] == strictest_rank
    )

    approvers = list(selected_rule.approvers) if decision == "require_approval" else []
    expires_in_seconds = (
        parse_duration(selected_rule.expires_in) if decision == "require_approval" else None
    )

    effective_args = copy.deepcopy(args)
    modifications: list[dict[str, Any]] = []
    usage_entries: list[dict[str, Any]] = []

    if decision != "deny":
        for rule in matched_models:
            if rule.effect == "modify":
                for modification in rule.modifications:
                    applied = apply_modification(effective_args, modification)
                    modifications.append(
                        {
                            "rule_id": rule.id,
                            "path": modification.path,
                            "op": modification.op,
                            "applied": applied,
                        }
                    )

        for rule in matched_models:
            if rule.limits is not None:
                amount = None
                if rule.limits.budget is not None:
                    amount = _budget_amount(args, rule.limits.budget.field)
                usage_entries.append({"rule_id": rule.id, "agent_id": agent_id, "amount": amount})
    else:
        effective_args = args
        modifications = []

    effective_args_hash = hash_json(effective_args)
    needs_risk_judge = decision != "deny" and any(rule.risk_judge for rule in matched_models)

    return EvaluationResult(
        policy_version=version,
        decision=decision,
        reason=reason,
        rule_id=selected_rule.id,
        matched_rules=matched_rules,
        approvers=approvers,
        expires_in_seconds=expires_in_seconds,
        needs_risk_judge=needs_risk_judge,
        judge_config=_judge_config(policy),
        effective_args=effective_args,
        effective_args_hash=effective_args_hash,
        modifications=modifications,
        usage_entries=usage_entries,
    )
