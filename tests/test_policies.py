"""Policy validation and deterministic evaluation tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from engine.context import build_rule_env
from engine.policies import (
    Effect,
    InMemoryUsageProvider,
    PolicyValidationError,
    canonical_policy_yaml,
    evaluate_policy,
    load_policy_yaml,
    window_start,
)
from engine.serialization import hash_json

ROOT = Path(__file__).resolve().parents[1]
TENANT = "ten_1"
AGENT = "agt_1"
NOW = datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)


def _env(tool: str, args: dict) -> dict:
    return build_rule_env(
        args=args,
        tool=tool,
        agent={"id": AGENT, "name": "Agent One", "owner": "Support"},
        user_id="usr_1",
        request={"id": "req_test", "tenant_id": TENANT},
        data_classification="internal",
    )


def run(policy, tool: str, args: dict, usage=None, *, now: datetime = NOW, agent_id: str = AGENT, tenant_id: str = TENANT, exclude_call_id: str | None = None):
    return evaluate_policy(
        policy,
        tenant_id=tenant_id,
        raw_args=args,
        env=_env(tool, args),
        usage_provider=usage or InMemoryUsageProvider(),
        agent_id=agent_id,
        now=now,
        exclude_call_id=exclude_call_id,
    )


def make_policy(rules: list[dict], risk_judge: dict | None = None) -> object:
    data = {"default": "deny", "rules": rules}
    if risk_judge is not None:
        data["risk_judge"] = risk_judge
    import yaml

    return load_policy_yaml(yaml.safe_dump(data, sort_keys=False))


# ---------------------------------------------------------------------------
# YAML loading / validation
# ---------------------------------------------------------------------------


def test_demo_policy_loads(policy_yaml: str) -> None:
    policy = load_policy_yaml(policy_yaml)
    assert policy.version == 1
    assert policy.default == "deny"
    assert [rule.id for rule in policy.rules] == [
        "refund-guardrails",
        "small-refunds",
        "large-refunds",
        "db-read-only",
        "no-bulk-delete",
        "masked-notes",
        "external-email-review",
        "customer-lookup",
    ]
    assert policy.rules[6].risk_judge is True
    assert policy.rules[0].limits is not None


def test_canonical_yaml_sets_server_version_first_and_roundtrips(policy_yaml: str) -> None:
    policy = load_policy_yaml(policy_yaml)
    body = canonical_policy_yaml(policy, 7)
    assert body.splitlines()[0] == "version: 7"
    reloaded = load_policy_yaml(body)
    assert reloaded.version == 7
    assert [rule.id for rule in reloaded.rules] == [rule.id for rule in policy.rules]


def test_canonical_yaml_quotes_boolean_like_strings(policy_yaml: str) -> None:
    body = canonical_policy_yaml(load_policy_yaml(policy_yaml), 2)
    assert "when: 'true'" in body
    assert load_policy_yaml(body).rules[5].when == "true"


@pytest.mark.parametrize(
    "yaml_text",
    [
        "",
        "   ",
        "- just a list",
        "default: allow\nrules: []\n",
        "default: deny\nunknown_key: 1\nrules: []\n",
        "default: deny\ndefault: allow\nrules: []\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: allow\n    when: \"__import__('os').system('id')\"\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: require_approval\n    when: 'true'\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: modify\n    when: 'true'\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: allow\n    when: 'true'\n    modifications:\n      - path: args.x\n        op: mask_email\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: modify\n    when: 'true'\n    modifications:\n      - path: args.x\n        op: set\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: modify\n    when: 'true'\n    modifications:\n      - path: x\n        op: mask_email\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: modify\n    when: 'true'\n    modifications:\n      - path: args._private\n        op: mask_email\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: allow\n    when: 'true'\n    limits:\n      budget:\n        field: sql.x\n        max: 10\n    approvers: [finance_lead]\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: allow\n    when: 'true'\n    limits:\n      rate:\n        max: 1\n        window: 1h\n        on_exceed: require_approval\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: allow\n    when: 'true'\n  - id: r1\n    tool: t\n    effect: deny\n    when: 'true'\n",
        "default: deny\nrules:\n  - id: Bad ID\n    tool: t\n    effect: allow\n    when: 'true'\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: allow\n    when: 'true'\n    risk_judge: true\nrisk_judge:\n  enabled: false\n",
        "default: deny\nrisk_judge:\n  approval_threshold: 0.8\n  deny_threshold: 0.5\nrules: []\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: require_approval\n    when: 'true'\n    approvers: [\"Bad Role!\"]\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: allow\n    when: 'true'\n    limits:\n      rate:\n        max: 0\n    approvers: [finance_lead]\n",
        "default: deny\nrules:\n  - id: r1\n    tool: t\n    effect: allow\n    when: 'true'\n    expires_in: 5y\n",
    ],
)
def test_invalid_policies_are_rejected(yaml_text: str) -> None:
    with pytest.raises(PolicyValidationError):
        load_policy_yaml(yaml_text)


def test_duplicate_nested_yaml_key_is_rejected() -> None:
    text = """
default: deny
rules:
  - id: r1
    tool: t
    effect: allow
    when: 'true'
    when: 'false'
"""
    with pytest.raises(PolicyValidationError, match="duplicate key"):
        load_policy_yaml(text)


def test_oversized_policy_is_rejected() -> None:
    text = "default: deny\nrules: []\n#" + ("a" * 140_000)
    with pytest.raises(PolicyValidationError):
        load_policy_yaml(text)


def test_duration_windows_are_normalized() -> None:
    policy = make_policy(
        [
            {
                "id": "limited",
                "tool": "payments.refund",
                "when": "true",
                "effect": "allow",
                "approvers": ["finance_lead"],
                "limits": {
                    "rate": {"max": 1, "window": " 1H ", "on_exceed": "require_approval"},
                    "budget": {"field": "args.amount", "max": 10, "window": "1D", "on_exceed": "require_approval"},
                },
            }
        ]
    )
    assert policy.rules[0].limits.rate.window == "1h"
    assert policy.rules[0].limits.budget.window == "1d"


# ---------------------------------------------------------------------------
# Demo policy outcomes
# ---------------------------------------------------------------------------


def test_no_active_policy_denies(policy_yaml: str) -> None:
    result = run(None, "payments.refund", {"amount": 500, "currency": "INR", "order_id": "o"})
    assert result.decision == "deny"
    assert result.policy_version is None
    assert result.rule_id is None
    assert result.matched_rules == []
    assert result.reason == "No active policy configured; default deny"


def test_no_matching_rule_means_deny(policy_yaml: str) -> None:
    policy = load_policy_yaml(policy_yaml)
    result = run(policy, "payments.refund", {"amount": 500, "currency": "USD", "order_id": "o"})
    assert result.decision == "deny"
    assert result.rule_id is None
    assert result.reason == "No policy rule matched; default deny"
    assert result.usage_entries == []
    result_unknown_tool = run(policy, "unknown.tool", {})
    assert result_unknown_tool.decision == "deny"
    assert result_unknown_tool.rule_id is None


@pytest.mark.parametrize(
    ("amount", "expected"),
    [
        (0.01, "allow"),
        (500, "allow"),
        (2000, "allow"),
        (2000.000001, "require_approval"),
        (2001, "require_approval"),
        (25000, "require_approval"),
    ],
)
def test_refund_amount_boundaries(policy_yaml: str, amount: float, expected: Effect) -> None:
    policy = load_policy_yaml(policy_yaml)
    result = run(
        policy, "payments.refund", {"amount": amount, "currency": "INR", "order_id": "o"}
    )
    assert result.decision == expected
    assert result.policy_version == 1


def test_large_refund_approval_details(policy_yaml: str) -> None:
    policy = load_policy_yaml(policy_yaml)
    args = {"amount": 25000, "currency": "INR", "order_id": "ORD-9"}
    result = run(policy, "payments.refund", args)
    assert result.decision == "require_approval"
    assert result.rule_id == "large-refunds"
    assert result.reason == "Refund above 2000 INR"
    assert result.approvers == ["finance_lead"]
    assert result.expires_in_seconds == 4 * 3600
    assert result.effective_args == args
    assert result.effective_args_hash == hash_json(args)
    assert result.usage_entries == [{"rule_id": "refund-guardrails", "agent_id": AGENT, "amount": 25000.0}]
    assert [item["rule_id"] for item in result.matched_rules] == [
        "refund-guardrails",
        "large-refunds",
    ]
    by_id = {item["rule_id"]: item for item in result.matched_rules}
    assert by_id["large-refunds"]["effect"] == "require_approval"
    assert by_id["refund-guardrails"]["effect"] == "allow"
    assert result.needs_risk_judge is False


def test_sql_rules(policy_yaml: str) -> None:
    policy = load_policy_yaml(policy_yaml)

    select = run(policy, "db.execute", {"sql": "SELECT * FROM customers WHERE id = 1"})
    assert select.decision == "allow"
    assert select.rule_id == "db-read-only"

    delete = run(policy, "db.execute", {"sql": "DELETE FROM customers"})
    assert delete.decision == "deny"
    assert delete.rule_id == "no-bulk-delete"
    assert "DELETE without a WHERE clause" in delete.reason
    assert delete.usage_entries == []

    delete_comment = run(policy, "db.execute", {"sql": "DELETE FROM customers -- WHERE id=1"})
    assert delete_comment.decision == "deny"
    assert delete_comment.rule_id == "no-bulk-delete"

    delete_with_where = run(policy, "db.execute", {"sql": "DELETE FROM customers WHERE id = 1"})
    assert delete_with_where.decision == "deny"
    assert delete_with_where.rule_id is None
    assert delete_with_where.reason == "No policy rule matched; default deny"

    multi = run(policy, "db.execute", {"sql": "SELECT 1; DROP TABLE customers"})
    assert multi.decision == "deny"
    assert multi.rule_id is None

    invalid = run(policy, "db.execute", {"sql": "SELEC nonsense"})
    assert invalid.decision == "deny"

    no_sql = run(policy, "db.execute", {})
    assert no_sql.decision == "deny"


def test_modify_masks_email_and_changes_effective_hash(policy_yaml: str) -> None:
    policy = load_policy_yaml(policy_yaml)
    args = {
        "ticket_id": "T-1",
        "note": "Customer asked for a refund.",
        "customer_email": "alice@example.com",
    }
    result = run(policy, "support.add_note", args)
    assert result.decision == "modify"
    assert result.rule_id == "masked-notes"
    assert result.effective_args["customer_email"] == "a***@example.com"
    assert result.effective_args["note"] == args["note"]
    assert result.effective_args_hash == hash_json(result.effective_args)
    assert result.effective_args_hash != hash_json(args)
    assert result.modifications == [
        {
            "rule_id": "masked-notes",
            "path": "args.customer_email",
            "op": "mask_email",
            "applied": True,
        }
    ]
    assert result.approvers == []
    assert result.usage_entries == []


def test_read_only_lookup_is_allowed(policy_yaml: str) -> None:
    policy = load_policy_yaml(policy_yaml)
    result = run(policy, "support.lookup_customer", {"email": "alice@example.com"})
    assert result.decision == "allow"
    assert result.rule_id == "customer-lookup"


def test_email_rule_requests_risk_judge(policy_yaml: str) -> None:
    policy = load_policy_yaml(policy_yaml)
    result = run(
        policy,
        "support.send_email",
        {"to": "alice@example.com", "subject": "Hi", "body": "Hello"},
    )
    assert result.decision == "allow"
    assert result.rule_id == "external-email-review"
    assert result.needs_risk_judge is True
    assert result.judge_config["approval_threshold"] == 0.6
    assert result.judge_config["deny_threshold"] == 0.9
    assert result.judge_config["approvers"] == ["security_engineer"]
    assert result.judge_config["expires_in_seconds"] == 4 * 3600


# ---------------------------------------------------------------------------
# Strictness, ties, modifications
# ---------------------------------------------------------------------------


def test_strictest_effect_wins_and_deny_skips_modifications() -> None:
    policy = make_policy(
        [
            {"id": "allow-all", "tool": "t", "when": "true", "effect": "allow"},
            {"id": "hold-big", "tool": "t", "when": "args.n > 100", "effect": "require_approval", "approvers": ["finance_lead"], "expires_in": "1h"},
            {
                "id": "mask-email",
                "tool": "t",
                "when": "true",
                "effect": "modify",
                "modifications": [{"path": "args.email", "op": "mask_email"}],
            },
            {"id": "deny-huge", "tool": "t", "when": "args.n > 5000", "effect": "deny"},
        ]
    )
    small = run(policy, "t", {"n": 50, "email": "alice@example.com"})
    assert small.decision == "modify"
    assert small.effective_args["email"] == "a***@example.com"
    assert [m["rule_id"] for m in small.matched_rules] == ["allow-all", "mask-email"]

    held = run(policy, "t", {"n": 500, "email": "alice@example.com"})
    assert held.decision == "require_approval"
    assert held.rule_id == "hold-big"
    assert held.approvers == ["finance_lead"]
    assert held.expires_in_seconds == 3600
    # Modification still applies to the effective arguments the approver will review.
    assert held.effective_args["email"] == "a***@example.com"

    denied = run(policy, "t", {"n": 6000, "email": "alice@example.com"})
    assert denied.decision == "deny"
    assert denied.rule_id == "deny-huge"
    assert denied.effective_args == {"n": 6000, "email": "alice@example.com"}
    assert denied.modifications == []
    assert denied.usage_entries == []
    assert len(denied.matched_rules) == 4


def test_tie_between_same_effect_rules_uses_policy_order() -> None:
    policy = make_policy(
        [
            {"id": "first-hold", "tool": "t", "when": "true", "effect": "require_approval", "approvers": ["finance_lead"], "expires_in": "1h"},
            {"id": "second-hold", "tool": "t", "when": "true", "effect": "require_approval", "approvers": ["security_engineer"], "expires_in": "2h"},
        ]
    )
    result = run(policy, "t", {})
    assert result.decision == "require_approval"
    assert result.rule_id == "first-hold"
    assert result.approvers == ["finance_lead"]
    assert result.expires_in_seconds == 3600
    assert len(result.matched_rules) == 2


def test_modification_ops_set_redact_mask_phone() -> None:
    policy = make_policy(
        [
            {
                "id": "rewrite",
                "tool": "t",
                "when": "true",
                "effect": "modify",
                "modifications": [
                    {"path": "args.flag", "op": "set", "value": True},
                    {"path": "args.nested.value", "op": "set", "value": 42},
                    {"path": "args.secret", "op": "redact"},
                    {"path": "args.phone", "op": "mask_phone"},
                    {"path": "args.email", "op": "mask_email"},
                ],
            }
        ]
    )
    result = run(
        policy,
        "t",
        {"flag": False, "nested": {}, "secret": "top-secret", "phone": "+1 555 010 9999", "email": "a@b.co"},
    )
    assert result.decision == "modify"
    assert result.effective_args == {
        "flag": True,
        "nested": {"value": 42},
        "secret": "[REDACTED]",
        "phone": "***9999",
        "email": "a***@b.co",
    }


def test_tool_wildcards_match() -> None:
    policy = make_policy(
        [{"id": "all-payments", "tool": "payments.*", "when": "true", "effect": "allow"}]
    )
    assert run(policy, "payments.refund", {}).decision == "allow"
    assert run(policy, "payments.capture", {}).decision == "allow"
    assert run(policy, "db.execute", {}).decision == "deny"


def test_risk_judge_rule_flag_on_allow_rule() -> None:
    policy = make_policy(
        [{"id": "judge-me", "tool": "t", "when": "true", "effect": "allow", "risk_judge": True}],
        risk_judge={
            "enabled": True,
            "approval_threshold": 0.5,
            "deny_threshold": 0.95,
            "approvers": ["security_engineer"],
            "expires_in": "2h",
        },
    )
    result = run(policy, "t", {})
    assert result.needs_risk_judge is True
    assert result.judge_config["approvers"] == ["security_engineer"]
    assert result.judge_config["expires_in_seconds"] == 7200


# ---------------------------------------------------------------------------
# Rate limits
# ---------------------------------------------------------------------------


def limit_policy(*, rate: dict | None = None, budget: dict | None = None) -> object:
    limits: dict = {}
    if rate is not None:
        limits["rate"] = rate
    if budget is not None:
        limits["budget"] = budget
    return make_policy(
        [
            {
                "id": "limited",
                "description": "Limited refunds",
                "tool": "payments.refund",
                "when": "args.currency == 'INR'",
                "effect": "allow",
                "approvers": ["finance_lead"],
                "expires_in": "1h",
                "limits": limits,
            }
        ]
    )


def record_usage(usage: InMemoryUsageProvider, *, rule_id: str = "limited", agent_id: str = AGENT, tenant_id: str = TENANT, amount=None, created_at: datetime = NOW, call_id: str | None = None) -> None:
    usage.record(
        [{"rule_id": rule_id, "amount": amount}],
        tenant_id=tenant_id,
        agent_id=agent_id,
        created_at=created_at,
        call_id=call_id,
    )


def test_rate_limit_escalates_when_exceeded() -> None:
    policy = limit_policy(rate={"max": 2, "window": "1h", "on_exceed": "require_approval", "scope": "agent"})
    usage = InMemoryUsageProvider()
    args = {"amount": 10, "currency": "INR"}
    assert run(policy, "payments.refund", args, usage).decision == "allow"
    record_usage(usage, created_at=NOW - timedelta(minutes=10), call_id="c1")
    assert run(policy, "payments.refund", args, usage).decision == "allow"
    record_usage(usage, created_at=NOW - timedelta(minutes=5), call_id="c2")
    result = run(policy, "payments.refund", args, usage)
    assert result.decision == "require_approval"
    assert result.rule_id == "limited"
    assert result.reason.startswith("Rate limit exceeded for rule 'limited'")
    entry = result.matched_rules[0]
    assert entry["base_effect"] == "allow"
    assert entry["effect"] == "require_approval"
    exceeded = entry["limits_exceeded"][0]
    assert exceeded["type"] == "rate"
    assert exceeded["observed"] == 2
    assert exceeded["would_be"] == 3
    assert exceeded["max"] == 2
    assert result.approvers == ["finance_lead"]
    assert result.expires_in_seconds == 3600


def test_rate_limit_scope_agent_vs_tenant() -> None:
    args = {"amount": 10, "currency": "INR"}
    agent_policy = limit_policy(rate={"max": 1, "window": "1h", "on_exceed": "deny", "scope": "agent"})
    usage = InMemoryUsageProvider()
    record_usage(usage, agent_id="agt_other", call_id="c1")
    assert run(agent_policy, "payments.refund", args, usage, agent_id=AGENT).decision == "allow"
    assert run(agent_policy, "payments.refund", args, usage, agent_id="agt_other").decision == "deny"

    tenant_policy = limit_policy(rate={"max": 1, "window": "1h", "on_exceed": "deny", "scope": "tenant"})
    assert run(tenant_policy, "payments.refund", args, usage, agent_id=AGENT).decision == "deny"


def test_rate_limit_window_and_tenant_isolation() -> None:
    policy = limit_policy(rate={"max": 1, "window": "1h", "on_exceed": "deny", "scope": "agent"})
    usage = InMemoryUsageProvider()
    record_usage(usage, created_at=NOW - timedelta(hours=2), call_id="old")
    assert run(policy, "payments.refund", {"amount": 10, "currency": "INR"}, usage).decision == "allow"

    record_usage(usage, created_at=NOW - timedelta(hours=1), call_id="boundary")
    # Exactly at the window boundary is still inside [since, until].
    assert run(policy, "payments.refund", {"amount": 10, "currency": "INR"}, usage).decision == "deny"

    other_tenant = InMemoryUsageProvider()
    record_usage(other_tenant, tenant_id="ten_other", created_at=NOW, call_id="other")
    assert run(policy, "payments.refund", {"amount": 10, "currency": "INR"}, other_tenant).decision == "allow"


def test_rate_limit_exclude_call_id_for_recheck() -> None:
    policy = limit_policy(rate={"max": 1, "window": "1h", "on_exceed": "deny", "scope": "agent"})
    usage = InMemoryUsageProvider()
    record_usage(usage, created_at=NOW - timedelta(minutes=5), call_id="req_self")
    args = {"amount": 10, "currency": "INR"}
    assert run(policy, "payments.refund", args, usage).decision == "deny"
    assert run(policy, "payments.refund", args, usage, exclude_call_id="req_self").decision == "allow"


def test_rate_limit_deny_has_no_usage_reservation() -> None:
    policy = limit_policy(rate={"max": 1, "window": "1h", "on_exceed": "deny", "scope": "agent"})
    usage = InMemoryUsageProvider()
    record_usage(usage, created_at=NOW - timedelta(minutes=5), call_id="c1")
    result = run(policy, "payments.refund", {"amount": 10, "currency": "INR"}, usage)
    assert result.decision == "deny"
    assert result.usage_entries == []
    assert result.effective_args == {"amount": 10, "currency": "INR"}


# ---------------------------------------------------------------------------
# Budgets
# ---------------------------------------------------------------------------


def test_budget_tenant_scope_counts_other_agents_but_agent_scope_does_not() -> None:
    usage = InMemoryUsageProvider()
    record_usage(usage, agent_id="agt_other", amount=600, created_at=NOW - timedelta(minutes=5), call_id="c1")
    args = {"amount": 500, "currency": "INR"}

    tenant_policy = limit_policy(budget={"field": "args.amount", "max": 1000, "window": "1d", "on_exceed": "require_approval", "scope": "tenant"})
    result = run(tenant_policy, "payments.refund", args, usage)
    assert result.decision == "require_approval"
    exceeded = result.matched_rules[0]["limits_exceeded"][0]
    assert exceeded["type"] == "budget"
    assert exceeded["spent"] == 600.0
    assert exceeded["amount"] == 500.0
    assert exceeded["projected"] == 1100.0
    assert exceeded["max"] == 1000.0
    assert "Budget exceeded" in result.reason

    agent_policy = limit_policy(budget={"field": "args.amount", "max": 1000, "window": "1d", "on_exceed": "require_approval", "scope": "agent"})
    assert run(agent_policy, "payments.refund", args, usage).decision == "allow"


def test_budget_boundary_is_inclusive_at_max() -> None:
    policy = limit_policy(budget={"field": "args.amount", "max": 1000, "window": "1d", "on_exceed": "deny", "scope": "tenant"})
    usage = InMemoryUsageProvider()
    record_usage(usage, amount=600, created_at=NOW - timedelta(minutes=5), call_id="c1")
    assert run(policy, "payments.refund", {"amount": 400, "currency": "INR"}, usage).decision == "allow"
    result = run(policy, "payments.refund", {"amount": 400.01, "currency": "INR"}, usage)
    assert result.decision == "deny"
    assert result.usage_entries == []


def test_budget_missing_or_invalid_amount_fails_closed() -> None:
    policy = limit_policy(budget={"field": "args.amount", "max": 1000, "window": "1d", "on_exceed": "require_approval", "scope": "tenant"})
    for bad_args in ({"currency": "INR"}, {"amount": -5, "currency": "INR"}, {"amount": "lots", "currency": "INR"}):
        result = run(policy, "payments.refund", bad_args)
        assert result.decision == "require_approval"
        exceeded = result.matched_rules[0]["limits_exceeded"][0]
        assert exceeded["type"] == "budget"
        assert "error" in exceeded
        assert "missing or invalid" in result.reason
        assert result.usage_entries == [{"rule_id": "limited", "agent_id": AGENT, "amount": None}]


def test_budget_uses_utc_calendar_day() -> None:
    policy = limit_policy(budget={"field": "args.amount", "max": 1000, "window": "1d", "on_exceed": "deny", "scope": "tenant"})
    now = datetime(2026, 12, 21, 0, 30, 0, tzinfo=UTC)
    usage = InMemoryUsageProvider()
    # Yesterday 23:30 UTC is outside today's calendar-day budget.
    record_usage(usage, amount=900, created_at=datetime(2026, 12, 20, 23, 30, tzinfo=UTC), call_id="yesterday")
    assert run(policy, "payments.refund", {"amount": 500, "currency": "INR"}, usage, now=now).decision == "allow"
    # Today 00:10 UTC counts.
    record_usage(usage, amount=900, created_at=datetime(2026, 12, 21, 0, 10, tzinfo=UTC), call_id="today")
    assert run(policy, "payments.refund", {"amount": 500, "currency": "INR"}, usage, now=now).decision == "deny"


def test_window_start_helper() -> None:
    assert window_start("1h", NOW) == NOW - timedelta(hours=1)
    assert window_start("1d", NOW, calendar_day=True) == datetime(2026, 12, 21, 0, 0, tzinfo=UTC)
    assert window_start("1d", NOW, calendar_day=False) == NOW - timedelta(days=1)


def test_rate_and_budget_exceeded_takes_strictest_limit() -> None:
    policy = limit_policy(
        rate={"max": 1, "window": "1h", "on_exceed": "require_approval", "scope": "agent"},
        budget={"field": "args.amount", "max": 100, "window": "1d", "on_exceed": "deny", "scope": "tenant"},
    )
    usage = InMemoryUsageProvider()
    record_usage(usage, amount=100, created_at=NOW - timedelta(minutes=5), call_id="c1")
    result = run(policy, "payments.refund", {"amount": 50, "currency": "INR"}, usage)
    assert result.decision == "deny"
    exceeded = result.matched_rules[0]["limits_exceeded"]
    assert {item["type"] for item in exceeded} == {"rate", "budget"}
    assert result.usage_entries == []


def test_limited_allow_reserves_usage_even_without_escalation() -> None:
    policy = limit_policy(budget={"field": "args.amount", "max": 1000, "window": "1d", "on_exceed": "require_approval", "scope": "tenant"})
    result = run(policy, "payments.refund", {"amount": 250, "currency": "INR"})
    assert result.decision == "allow"
    assert result.usage_entries == [{"rule_id": "limited", "agent_id": AGENT, "amount": 250.0}]
