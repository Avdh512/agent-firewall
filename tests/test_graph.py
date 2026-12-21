"""Workflow tests for the LangGraph decision engine, including resume and recheck."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from engine.graph import ActivePolicy, ExecutionClaim, GraphDeps, build_graph
from engine.policies import (
    InMemoryUsageProvider,
    Policy,
    load_policy_yaml,
)
from engine.risk import StaticRiskJudge, UnavailableRiskJudge
from engine.serialization import hash_json
from executor.base import ToolExecutor
from executor.mock_tools import DEFAULT_HANDLERS

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)
TENANT = "ten_1"
AGENT = "agt_1"


@dataclass
class PolicyHolder:
    policy: Policy | None
    version: int = 1

    def __call__(self, tenant_id: str) -> ActivePolicy | None:
        if self.policy is None:
            return None
        return ActivePolicy(version=self.version, policy=self.policy)

    def set(self, policy: Policy | None, version: int) -> None:
        self.policy = policy
        self.version = version


class SpyExecutor:
    def __init__(self, handlers: dict | None = None, default_timeout: float = 1.0) -> None:
        self.inner = ToolExecutor(
            dict(DEFAULT_HANDLERS if handlers is None else handlers),
            default_timeout_seconds=default_timeout,
        )
        self.calls: list[dict[str, Any]] = []

    def execute(self, **kwargs: Any):
        self.calls.append(dict(kwargs))
        return self.inner.execute(**kwargs)

    def close(self) -> None:
        self.inner.close()


class FakeLifecycle:
    def __init__(self) -> None:
        self.next_claim: ExecutionClaim | None = None
        self.claims: list[tuple[str, str]] = []

    def begin_execution(self, *, tenant_id: str, request_id: str) -> ExecutionClaim:
        self.claims.append((tenant_id, request_id))
        if self.next_claim is not None:
            return self.next_claim
        return ExecutionClaim(proceed=True)


class ExplodingJudge:
    name = "exploding"

    def assess(self, request):  # pragma: no cover - must never be called
        raise AssertionError("risk judge should not have been called")


class RaisingJudge:
    name = "raising"

    def assess(self, request):
        raise RuntimeError("provider down")


class BadOutputJudge:
    name = "bad-output"

    def assess(self, request):
        return type("Bad", (), {"score": 1.5, "reasons": ["too big"]})()


@dataclass
class Harness:
    graph: Any
    holder: PolicyHolder
    usage: InMemoryUsageProvider
    executor: SpyExecutor
    lifecycle: FakeLifecycle

    def config(self, request_id: str) -> dict[str, Any]:
        return {"configurable": {"thread_id": request_id}}

    def initial_state(
        self,
        request_id: str,
        tool: str,
        args: dict[str, Any],
        *,
        read_only: bool = False,
        agent_id: str = AGENT,
        user_id: str | None = "usr_1",
    ) -> dict[str, Any]:
        return {
            "request_id": request_id,
            "tenant_id": TENANT,
            "agent_id": agent_id,
            "user_id": user_id,
            "tool": tool,
            "args": args,
            "metadata": {
                "agent": {"id": agent_id, "name": "Support Agent", "owner": "Support"},
                "tool_meta": {"read_only": read_only},
                "data_classification": "internal",
            },
        }

    def run(self, request_id: str, tool: str, args: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self.graph.invoke(
            self.initial_state(request_id, tool, args, **kwargs), self.config(request_id)
        )

    def resume(
        self,
        request_id: str,
        *,
        verdict: str = "approve",
        approver_id: str = "op_finance",
        comment: str | None = "looks good",
        args_hash: str | None = None,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        value: dict[str, Any] = {
            "verdict": verdict,
            "approver_id": approver_id,
            "comment": comment,
            "approval_id": approval_id or "apr_" + request_id.split("_", 1)[1],
        }
        if args_hash is not None:
            value["args_hash"] = args_hash
        return self.graph.invoke(Command(resume=value), self.config(request_id))

    def state(self, request_id: str) -> dict[str, Any]:
        return self.graph.get_state(self.config(request_id)).values

    def update(self, request_id: str, values: dict[str, Any]) -> None:
        self.graph.update_state(self.config(request_id), values)


def make_policy(rules: list[dict[str, Any]], risk_judge: dict[str, Any] | None = None) -> Policy:
    data: dict[str, Any] = {"default": "deny", "rules": rules}
    if risk_judge is not None:
        data["risk_judge"] = risk_judge
    return load_policy_yaml(yaml.safe_dump(data, sort_keys=False))


def make_harness(
    policy: Policy | None = None,
    *,
    judge: Any = None,
    version: int = 1,
    usage: InMemoryUsageProvider | None = None,
    handlers: dict | None = None,
    lifecycle: FakeLifecycle | None = None,
    timeout: float = 1.0,
) -> Harness:
    if policy is None:
        policy = load_policy_yaml((ROOT / "policies" / "demo.yaml").read_text(encoding="utf-8"))
    holder = PolicyHolder(policy, version)
    usage = usage or InMemoryUsageProvider()
    executor = SpyExecutor(handlers, default_timeout=timeout)
    lifecycle = lifecycle or FakeLifecycle()
    deps = GraphDeps(
        policy_provider=holder,
        usage_provider=usage,
        executor=executor,
        risk_judge=judge or UnavailableRiskJudge(),
        clock=lambda: NOW,
        lifecycle=lifecycle,
        tool_timeout_seconds=timeout,
    )
    graph = build_graph(deps, InMemorySaver())
    return Harness(graph=graph, holder=holder, usage=usage, executor=executor, lifecycle=lifecycle)


def refund(amount: float = 500, currency: str = "INR", order_id: str = "ORD-1") -> dict[str, Any]:
    return {"amount": amount, "currency": currency, "order_id": order_id}


# ---------------------------------------------------------------------------
# Direct paths
# ---------------------------------------------------------------------------


def test_allow_executes_tool_once_and_carries_spec_state() -> None:
    h = make_harness()
    args = refund(500)
    out = h.run("req_allow", "payments.refund", args)
    assert out["status"] == "succeeded"
    assert out["decision"] == "allow"
    assert out["result"]["amount"] == 500
    assert out["result"]["refund_id"].startswith("rfnd_")
    assert out["args"] == args
    assert out["args_hash"] == hash_json(args)
    assert out["effective_args"] == args
    assert out["effective_args_hash"] == hash_json(args)
    assert out["risk"] is None
    assert out["policy_version"] == 1
    assert out["tenant_id"] == TENANT
    assert out["agent_id"] == AGENT
    assert out["user_id"] == "usr_1"
    assert [rule["rule_id"] for rule in out["matched_rules"]] == [
        "refund-guardrails",
        "small-refunds",
    ]
    assert len(h.executor.calls) == 1
    call = h.executor.calls[0]
    assert call["tool"] == "payments.refund"
    assert call["args"] == args
    assert call["call_id"] == "req_allow"
    assert call["idempotency_key"] == "req_allow"
    assert h.lifecycle.claims == [(TENANT, "req_allow")]


def test_deny_does_not_execute_or_reserve_usage() -> None:
    h = make_harness()
    out = h.run("req_deny", "db.execute", {"sql": "DELETE FROM customers"})
    assert out["status"] == "denied"
    assert out["decision"] == "deny"
    assert out["rule_id"] == "no-bulk-delete"
    assert out["result"] is None
    assert out["usage_entries"] == []
    assert out["effective_args"] == {"sql": "DELETE FROM customers"}
    assert h.executor.calls == []
    assert h.lifecycle.claims == []


def test_modify_runs_with_effective_arguments() -> None:
    h = make_harness()
    args = {
        "ticket_id": "T-1",
        "note": "Please help",
        "customer_email": "alice@example.com",
    }
    out = h.run("req_mod", "support.add_note", args)
    assert out["status"] == "succeeded"
    assert out["decision"] == "modify"
    assert out["rule_id"] == "masked-notes"
    assert out["effective_args"]["customer_email"] == "a***@example.com"
    assert out["args"]["customer_email"] == "alice@example.com"
    assert out["args_hash"] != out["effective_args_hash"]
    assert out["result"]["customer_email"] == "a***@example.com"
    assert h.executor.calls[0]["args"]["customer_email"] == "a***@example.com"


def test_no_policy_means_deny() -> None:
    h = make_harness()
    h.holder.set(None, 0)
    out = h.run("req_nopolicy", "payments.refund", refund(500))
    assert out["status"] == "denied"
    assert out["decision"] == "deny"
    assert out["policy_version"] is None
    assert out["reason"] == "No active policy configured; default deny"
    assert h.executor.calls == []


# ---------------------------------------------------------------------------
# Approval interrupt / resume / rejection
# ---------------------------------------------------------------------------


def test_pending_approval_interrupts_then_resumes_and_executes_once() -> None:
    h = make_harness()
    args = refund(25000, order_id="ORD-BIG")
    out = h.run("req_large", "payments.refund", args)
    assert "__interrupt__" in out
    assert out["status"] == "pending_approval"
    assert out["decision"] == "require_approval"
    assert out["rule_id"] == "large-refunds"
    assert out["approvers"] == ["finance_lead"]
    assert out["expires_in_seconds"] == 4 * 3600
    assert h.executor.calls == []
    assert out["usage_entries"] == [
        {"rule_id": "refund-guardrails", "agent_id": AGENT, "amount": 25000.0}
    ]

    payload = out["__interrupt__"][0].value
    assert payload["type"] == "approval_required"
    assert payload["request_id"] == "req_large"
    assert payload["args_hash"] == hash_json(args)
    assert payload["approvers"] == ["finance_lead"]
    assert payload["expires_in_seconds"] == 4 * 3600
    assert payload["args_preview"] == args

    resumed = h.resume("req_large", args_hash=payload["args_hash"])
    assert resumed["status"] == "succeeded"
    assert resumed["decision"] == "require_approval"
    assert resumed["approval"]["verdict"] == "approve"
    assert resumed["approval"]["approver_id"] == "op_finance"
    assert resumed["recheck"]["allowed"] is True
    assert resumed["recheck"]["policy_version"] == 1
    assert resumed["recheck"]["decision"] == "require_approval"
    assert resumed["result"]["amount"] == 25000
    assert len(h.executor.calls) == 1
    assert h.executor.calls[0]["args"] == args
    assert resumed["usage_entries"] == [
        {"rule_id": "refund-guardrails", "agent_id": AGENT, "amount": 25000.0}
    ]


def test_interrupt_payload_preview_is_redacted() -> None:
    policy = make_policy(
        [
            {
                "id": "note-review",
                "tool": "support.add_note",
                "when": "true",
                "effect": "require_approval",
                "approvers": ["finance_lead"],
                "expires_in": "1h",
            }
        ]
    )
    h = make_harness(policy)
    args = {
        "ticket_id": "T-9",
        "note": "Email alice@example.com about account 4111111111111111",
        "customer_email": "alice@example.com",
        "password": "hunter2",
    }
    out = h.run("req_redact", "support.add_note", args)
    payload = out["__interrupt__"][0].value
    assert payload["args_preview"]["customer_email"] == "a***@example.com"
    assert payload["args_preview"]["password"] == "[REDACTED]"
    assert "alice@example.com" not in json.dumps(payload)
    assert "hunter2" not in json.dumps(payload)
    # The actual effective arguments for execution are unchanged.
    assert out["effective_args"]["customer_email"] == "alice@example.com"


def test_rejection_denies_and_does_not_execute() -> None:
    h = make_harness()
    args = refund(25000)
    out = h.run("req_reject", "payments.refund", args)
    payload = out["__interrupt__"][0].value
    rejected = h.resume(
        "req_reject",
        verdict="reject",
        approver_id="op_finance",
        comment="not justified",
        args_hash=payload["args_hash"],
    )
    assert rejected["status"] == "rejected"
    assert rejected["decision"] == "deny"
    assert rejected["approval"]["verdict"] == "reject"
    assert rejected["usage_entries"] == []
    assert "Rejected by op_finance: not justified" in rejected["reason"]
    assert h.executor.calls == []


def test_unknown_verdict_defaults_to_reject() -> None:
    h = make_harness()
    out = h.run("req_weird", "payments.refund", refund(25000))
    assert "__interrupt__" in out
    resumed = h.graph.invoke(
        Command(resume={"verdict": "maybe", "approver_id": "op_finance"}),
        h.config("req_weird"),
    )
    assert resumed["status"] == "rejected"
    assert h.executor.calls == []


def test_resume_with_wrong_approved_hash_is_blocked() -> None:
    h = make_harness()
    out = h.run("req_bind", "payments.refund", refund(25000))
    payload = out["__interrupt__"][0].value
    wrong_hash = hash_json(refund(1))
    assert wrong_hash != payload["args_hash"]
    resumed = h.resume("req_bind", args_hash=wrong_hash)
    assert resumed["status"] == "denied"
    assert resumed["decision"] == "deny"
    assert "Approval binding mismatch" in resumed["reason"]
    assert resumed["usage_entries"] == []
    assert h.executor.calls == []


# ---------------------------------------------------------------------------
# Recheck: policy changes and argument tampering after approval
# ---------------------------------------------------------------------------


def test_recheck_blocks_when_policy_changes_to_deny() -> None:
    h = make_harness()
    out = h.run("req_policy_deny", "payments.refund", refund(25000))
    original_hash = out["__interrupt__"][0].value["args_hash"]
    h.holder.set(
        make_policy(
            [{"id": "now-deny", "tool": "payments.refund", "when": "true", "effect": "deny"}]
        ),
        2,
    )
    resumed = h.resume("req_policy_deny", args_hash=original_hash)
    assert resumed["status"] == "denied"
    assert resumed["decision"] == "deny"
    assert resumed["reason"].startswith("Policy changed after approval:")
    assert resumed["recheck"]["allowed"] is False
    assert resumed["recheck"]["policy_version"] == 2
    assert resumed["usage_entries"] == []
    assert h.executor.calls == []


def test_recheck_blocks_when_active_policy_was_removed() -> None:
    h = make_harness()
    out = h.run("req_no_active", "payments.refund", refund(25000))
    original_hash = out["__interrupt__"][0].value["args_hash"]
    h.holder.set(None, 2)
    resumed = h.resume("req_no_active", args_hash=original_hash)
    assert resumed["status"] == "denied"
    assert resumed["reason"].startswith("Policy changed after approval: No active policy")
    assert h.executor.calls == []


def test_recheck_blocks_when_policy_still_requires_approval_but_version_changed() -> None:
    h = make_harness()
    out = h.run("req_new_approval", "payments.refund", refund(25000))
    original_hash = out["__interrupt__"][0].value["args_hash"]
    h.holder.set(
        make_policy(
            [
                {
                    "id": "large-refunds",
                    "tool": "payments.refund",
                    "when": "args.amount > 2000",
                    "effect": "require_approval",
                    "approvers": ["admin"],
                    "expires_in": "4h",
                }
            ]
        ),
        2,
    )
    resumed = h.resume("req_new_approval", args_hash=original_hash)
    assert resumed["status"] == "denied"
    assert resumed["reason"] == "Policy changed after approval; re-submit for a fresh approval"
    assert h.executor.calls == []


def test_recheck_allows_when_new_policy_is_looser_and_arguments_unchanged() -> None:
    h = make_harness()
    out = h.run("req_looser", "payments.refund", refund(25000))
    original_hash = out["__interrupt__"][0].value["args_hash"]
    h.holder.set(
        make_policy(
            [{"id": "allow-refunds", "tool": "payments.refund", "when": "true", "effect": "allow"}]
        ),
        2,
    )
    resumed = h.resume("req_looser", args_hash=original_hash)
    assert resumed["status"] == "succeeded"
    assert resumed["decision"] == "require_approval"
    assert resumed["recheck"]["allowed"] is True
    assert resumed["recheck"]["policy_version"] == 2
    assert resumed["recheck"]["decision"] == "allow"
    assert resumed["usage_entries"] == []
    assert len(h.executor.calls) == 1


def test_recheck_blocks_when_modifications_differ_after_policy_change() -> None:
    policy_v1 = make_policy(
        [
            {
                "id": "note-review",
                "tool": "support.add_note",
                "when": "true",
                "effect": "require_approval",
                "approvers": ["finance_lead"],
                "expires_in": "1h",
            }
        ]
    )
    policy_v2 = make_policy(
        [
            {
                "id": "note-allow-masked",
                "tool": "support.add_note",
                "when": "true",
                "effect": "modify",
                "modifications": [{"path": "args.customer_email", "op": "mask_email"}],
            }
        ]
    )
    h = make_harness(policy_v1)
    args = {"ticket_id": "T-1", "note": "Hello", "customer_email": "alice@example.com"}
    out = h.run("req_mod_change", "support.add_note", args)
    original_hash = out["__interrupt__"][0].value["args_hash"]
    assert original_hash == hash_json(args)
    h.holder.set(policy_v2, 2)
    resumed = h.resume("req_mod_change", args_hash=original_hash)
    assert resumed["status"] == "denied"
    assert "Arguments or policy modifications changed after approval" in resumed["reason"]
    assert h.executor.calls == []


def test_recheck_blocks_when_new_policy_adds_risk_review() -> None:
    h = make_harness()
    out = h.run("req_new_judge", "payments.refund", refund(25000))
    original_hash = out["__interrupt__"][0].value["args_hash"]
    h.holder.set(
        make_policy(
            [
                {
                    "id": "large-refunds",
                    "tool": "payments.refund",
                    "when": "args.amount > 2000",
                    "effect": "require_approval",
                    "approvers": ["finance_lead"],
                    "expires_in": "4h",
                    "risk_judge": True,
                }
            ]
        ),
        2,
    )
    resumed = h.resume("req_new_judge", args_hash=original_hash)
    # Version changed, rule still requires approval: a fresh approval is required.
    assert resumed["status"] == "denied"
    assert h.executor.calls == []


def test_recheck_blocks_when_effective_args_tampered_without_hash_update() -> None:
    h = make_harness()
    out = h.run("req_tamper1", "payments.refund", refund(25000))
    original_hash = out["__interrupt__"][0].value["args_hash"]
    h.update("req_tamper1", {"effective_args": refund(1)})
    resumed = h.resume("req_tamper1", args_hash=original_hash)
    assert resumed["status"] == "denied"
    assert resumed["reason"].startswith("Approval binding failed")
    assert resumed["recheck"]["allowed"] is False
    assert h.executor.calls == []


def test_recheck_blocks_when_effective_args_and_hash_tampered_together() -> None:
    h = make_harness()
    out = h.run("req_tamper2", "payments.refund", refund(25000))
    original_hash = out["__interrupt__"][0].value["args_hash"]
    tampered = refund(1)
    h.update(
        "req_tamper2",
        {"effective_args": tampered, "effective_args_hash": hash_json(tampered)},
    )
    resumed = h.resume("req_tamper2", args_hash=original_hash)
    assert resumed["status"] == "denied"
    assert "Approval binding mismatch" in resumed["reason"]
    assert h.executor.calls == []


# ---------------------------------------------------------------------------
# Risk judge behavior
# ---------------------------------------------------------------------------


def judge_policy(*, rule_effect: str = "allow", extra_rule: dict[str, Any] | None = None) -> Policy:
    rule: dict[str, Any] = {
        "id": "judge-me",
        "tool": "support.send_email",
        "when": "true",
        "effect": rule_effect,
        "risk_judge": True,
    }
    if rule_effect == "require_approval":
        rule["approvers"] = ["finance_lead"]
        rule["expires_in"] = "1h"
    rules = [rule]
    if extra_rule is not None:
        rules.append(extra_rule)
    return make_policy(
        rules,
        risk_judge={
            "enabled": True,
            "approval_threshold": 0.6,
            "deny_threshold": 0.9,
            "approvers": ["security_engineer"],
            "expires_in": "2h",
        },
    )


EMAIL_ARGS = {"to": "alice@example.com", "subject": "Hello", "body": "Your refund is ready."}


@pytest.mark.parametrize(
    ("score", "expected_effect"),
    [(0.0, "allow"), (0.2, "allow"), (0.59, "allow"), (0.6, "require_approval"), (0.89, "require_approval"), (0.9, "deny"), (1.0, "deny")],
)
def test_judge_score_thresholds_map_to_stricter_outcomes(score: float, expected_effect: str) -> None:
    h = make_harness(judge_policy(), judge=StaticRiskJudge(score, ["test reason"]))
    out = h.run("req_judge", "support.send_email", EMAIL_ARGS)
    if expected_effect == "allow":
        assert out["status"] == "succeeded"
        assert out["risk"]["escalated"] is False
        assert out["risk"]["final_decision"] == "allow"
        assert len(h.executor.calls) == 1
    elif expected_effect == "require_approval":
        assert "__interrupt__" in out
        assert out["status"] == "pending_approval"
        assert out["decision"] == "require_approval"
        assert out["risk"]["escalated"] is True
        assert out["risk"]["judge_effect"] == "require_approval"
        assert out["risk"]["final_decision"] == "require_approval"
        assert out["risk"]["score"] == score
        assert out["approvers"] == ["security_engineer"]
        assert out["expires_in_seconds"] == 7200
        assert out["rule_id"] == "judge-me"
        assert "Risk judge escalated the call" in out["reason"]
        assert h.executor.calls == []
        resumed = h.resume("req_judge", approver_id="op_security", args_hash=out["effective_args_hash"])
        assert resumed["status"] == "succeeded"
        assert resumed["decision"] == "require_approval"
        assert resumed["recheck"]["allowed"] is True
        assert resumed["recheck"]["decision"] == "allow"
        assert len(h.executor.calls) == 1
    else:
        assert out["status"] == "denied"
        assert out["decision"] == "deny"
        assert out["risk"]["escalated"] is True
        assert out["risk"]["judge_effect"] == "deny"
        assert out["risk"]["final_decision"] == "deny"
        assert "Risk judge denied the call" in out["reason"]
        assert out["usage_entries"] == []
        assert h.executor.calls == []


def test_judge_cannot_loosen_a_require_approval_rule() -> None:
    h = make_harness(judge_policy(rule_effect="require_approval"), judge=StaticRiskJudge(0.0, ["low risk"]))
    out = h.run("req_judge_no_loosen", "support.send_email", EMAIL_ARGS)
    assert "__interrupt__" in out
    assert out["status"] == "pending_approval"
    assert out["decision"] == "require_approval"
    assert out["approvers"] == ["finance_lead"]
    assert out["expires_in_seconds"] == 3600
    assert out["risk"]["judge_effect"] == "allow"
    assert out["risk"]["escalated"] is False
    assert out["risk"]["final_decision"] == "require_approval"
    resumed = h.resume("req_judge_no_loosen", args_hash=out["effective_args_hash"])
    assert resumed["status"] == "succeeded"
    assert len(h.executor.calls) == 1


def test_judge_is_not_called_for_deny_rules() -> None:
    policy = make_policy(
        [
            {
                "id": "deny-email",
                "tool": "support.send_email",
                "when": "true",
                "effect": "deny",
                "risk_judge": True,
            }
        ],
        risk_judge={
            "enabled": True,
            "approvers": ["security_engineer"],
            "expires_in": "1h",
        },
    )
    h = make_harness(policy, judge=ExplodingJudge())
    out = h.run("req_deny_judge", "support.send_email", EMAIL_ARGS)
    assert out["status"] == "denied"
    assert out["decision"] == "deny"
    assert out["risk"] is None
    assert h.executor.calls == []


def test_unavailable_judge_fails_closed_for_writes() -> None:
    h = make_harness(judge_policy(), judge=UnavailableRiskJudge())
    out = h.run("req_judge_down", "support.send_email", EMAIL_ARGS)
    assert "__interrupt__" in out
    assert out["status"] == "pending_approval"
    assert out["risk"]["unavailable"] is True
    assert out["risk"]["judge_effect"] == "require_approval"
    assert out["approvers"] == ["security_engineer"]
    assert out["risk"]["reasons"][0].startswith("Risk judge unavailable; failing closed")
    assert h.executor.calls == []


def test_unavailable_judge_allows_read_only_calls_to_keep_rule_outcome() -> None:
    policy = make_policy(
        [
            {
                "id": "lookup-judge",
                "tool": "support.lookup_customer",
                "when": "true",
                "effect": "allow",
                "risk_judge": True,
            }
        ],
        risk_judge={
            "enabled": True,
            "approvers": ["security_engineer"],
            "expires_in": "1h",
        },
    )
    h = make_harness(policy, judge=UnavailableRiskJudge())
    out = h.run(
        "req_lookup_down",
        "support.lookup_customer",
        {"email": "alice@example.com"},
        read_only=True,
    )
    assert out["status"] == "succeeded"
    assert out["decision"] == "allow"
    assert out["risk"]["unavailable"] is True
    assert out["risk"]["judge_effect"] == "allow"
    assert out["risk"]["escalated"] is False
    assert len(h.executor.calls) == 1


@pytest.mark.parametrize("judge", [RaisingJudge(), BadOutputJudge()])
def test_judge_errors_fail_closed_for_writes(judge: Any) -> None:
    h = make_harness(judge_policy(), judge=judge)
    out = h.run("req_judge_err", "support.send_email", EMAIL_ARGS)
    assert out["status"] == "pending_approval"
    assert out["risk"]["unavailable"] is True
    assert out["risk"]["judge_effect"] == "require_approval"
    assert h.executor.calls == []


def test_judge_cannot_override_allow_into_looser_than_deny_rule() -> None:
    # Deny rule plus judge rule: base decision is deny, so judge is skipped entirely.
    policy = judge_policy(
        rule_effect="allow",
        extra_rule={
            "id": "deny-external",
            "tool": "support.send_email",
            "when": "contains(args.to, '@external.test')",
            "effect": "deny",
        },
    )
    h = make_harness(policy, judge=StaticRiskJudge(0.0, ["looks fine"]))
    out = h.run("req_deny_wins", "support.send_email", {**EMAIL_ARGS, "to": "x@external.test"})
    assert out["status"] == "denied"
    assert out["decision"] == "deny"
    assert out["risk"] is None
    assert h.executor.calls == []


# ---------------------------------------------------------------------------
# Executor failures and lifecycle claims
# ---------------------------------------------------------------------------


def test_tool_failure_marks_failed() -> None:
    def failing(args, key):
        raise ValueError("processor rejected the refund")

    h = make_harness(handlers={"payments.refund": failing})
    out = h.run("req_fail", "payments.refund", refund(500))
    assert out["status"] == "failed"
    assert out["result"] is None
    assert out["error"].startswith("ValueError: processor rejected")
    assert out["decision"] == "allow"


def test_tool_timeout_marks_unknown() -> None:
    def slow(args, key):
        time.sleep(0.3)
        return {"late": True}

    h = make_harness(handlers={"payments.refund": slow}, timeout=0.05)
    out = h.run("req_timeout", "payments.refund", refund(500))
    try:
        assert out["status"] == "unknown"
        assert out["result"] is None
        assert "timed out" in out["error"]
        assert "unknown" in out["error"]
    finally:
        time.sleep(0.3)
        h.executor.close()


def test_registered_tool_missing_marks_failed() -> None:
    h = make_harness(handlers={})
    out = h.run("req_missing_handler", "payments.refund", refund(500))
    assert out["status"] == "failed"
    assert "not registered" in out["error"]


def test_lifecycle_claim_existing_result_skips_execution() -> None:
    lifecycle = FakeLifecycle()
    lifecycle.next_claim = ExecutionClaim(
        proceed=False,
        status="succeeded",
        decision="allow",
        result={"cached": True},
    )
    h = make_harness(lifecycle=lifecycle)
    out = h.run("req_claim", "payments.refund", refund(500))
    assert out["status"] == "succeeded"
    assert out["result"] == {"cached": True}
    assert out["execution_skipped"] is True
    assert h.executor.calls == []
    assert lifecycle.claims == [(TENANT, "req_claim")]


def test_lifecycle_claim_in_progress_marks_unknown_without_execution() -> None:
    lifecycle = FakeLifecycle()
    lifecycle.next_claim = ExecutionClaim(
        proceed=False, status="unknown", error="already executing elsewhere"
    )
    h = make_harness(lifecycle=lifecycle)
    out = h.run("req_claim_busy", "payments.refund", refund(500))
    assert out["status"] == "unknown"
    assert out["error"] == "already executing elsewhere"
    assert h.executor.calls == []


def test_journal_of_approval_node_side_effects_is_empty_before_interrupt() -> None:
    """The approval node must only call interrupt(); verified by resuming without a second execute."""
    h = make_harness()
    out = h.run("req_side_effect", "payments.refund", refund(25000))
    assert h.executor.calls == []
    assert len(h.lifecycle.claims) == 0
    resumed = h.resume("req_side_effect", args_hash=out["effective_args_hash"])
    assert resumed["status"] == "succeeded"
    assert len(h.lifecycle.claims) == 1
    assert len(h.executor.calls) == 1
