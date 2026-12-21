"""LangGraph decision workflow with interrupt-based approval and safe resume."""

from __future__ import annotations

import copy
import logging
import math
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from engine.context import build_rule_env
from engine.policies import (
    EFFECT_RANK,
    Effect,
    Policy,
    UsageProvider,
    evaluate_policy,
    stricter,
)
from engine.risk import (
    RiskAssessment,
    RiskJudge,
    RiskJudgeError,
    RiskJudgeInput,
    judge_effect_for_score,
)
from engine.serialization import hash_json, redact_args
from engine.state import FirewallState
from engine.timeutil import utcnow

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ActivePolicy:
    version: int
    policy: Policy
    policy_id: str | None = None


class PolicyProvider(Protocol):
    def __call__(self, tenant_id: str) -> ActivePolicy | None: ...


class ToolRunner(Protocol):
    def execute(
        self,
        *,
        tool: str,
        args: dict[str, Any],
        idempotency_key: str,
        call_id: str,
        timeout_seconds: float | None = None,
    ) -> Any: ...


@dataclass
class ExecutionClaim:
    """Result of atomically claiming a call for execution."""

    proceed: bool
    status: str | None = None
    decision: str | None = None
    result: dict[str, Any] | None = None
    error: str | None = None
    reason: str | None = None


class ExecutionLifecycle(Protocol):
    """Persistence hook that prevents duplicate execution across workers."""

    def begin_execution(self, *, tenant_id: str, request_id: str) -> ExecutionClaim: ...


@dataclass
class GraphDeps:
    policy_provider: PolicyProvider
    usage_provider: UsageProvider
    executor: ToolRunner
    risk_judge: RiskJudge
    clock: Callable[[], datetime] = utcnow
    lifecycle: ExecutionLifecycle | None = None
    tool_timeout_seconds: float = 10.0


def _tool_meta(state: FirewallState) -> dict[str, Any]:
    metadata = state.get("metadata") or {}
    meta = metadata.get("tool_meta")
    return meta if isinstance(meta, dict) else {}


def _agent_meta(state: FirewallState) -> dict[str, Any]:
    metadata = state.get("metadata") or {}
    agent = metadata.get("agent")
    return agent if isinstance(agent, dict) and agent else {"id": state.get("agent_id")}


def _metadata_sql(state: FirewallState) -> dict[str, Any] | None:
    metadata = state.get("metadata") or {}
    sql_info = metadata.get("sql")
    return sql_info if isinstance(sql_info, dict) else None


def _env_for_state(state: FirewallState) -> dict[str, Any]:
    metadata = state.get("metadata") or {}
    env = build_rule_env(
        args=state.get("args") or {},
        tool=state.get("tool") or "",
        agent=_agent_meta(state),
        user_id=state.get("user_id"),
        request={"id": state.get("request_id"), "tenant_id": state.get("tenant_id")},
        data_classification=str(metadata.get("data_classification") or "internal"),
    )
    sql_meta = _metadata_sql(state)
    if sql_meta is not None:
        env["sql"] = sql_meta
    return env


def _fallback_risk(state: FirewallState, judge_config: dict[str, Any], exc: Exception) -> dict[str, Any]:
    tool_meta = _tool_meta(state)
    read_only = bool(tool_meta.get("read_only", False))
    if read_only:
        reasons = ["Risk judge unavailable; read-only call keeps its rule outcome."]
        judge_effect = "allow"
    else:
        reasons = ["Risk judge unavailable; failing closed for write tools."]
        judge_effect = "require_approval"
    return {
        "score": 1.0 if not read_only else 0.0,
        "reasons": reasons,
        "judge_effect": judge_effect,
        "unavailable": True,
        "error": type(exc).__name__,
        "model": "unavailable",
        "thresholds": {
            "approval": judge_config.get("approval_threshold", 0.6),
            "deny": judge_config.get("deny_threshold", 0.9),
        },
    }


def build_graph(deps: GraphDeps, checkpointer: BaseCheckpointSaver | None = None) -> Any:
    """Compile the Agent Firewall workflow.

    Node order matches the spec: normalize → enrich → rules → (risk_judge) →
    decide → (approval → recheck) → execute → record. The approval node has no
    side effects before ``interrupt()`` so resuming re-runs it safely.
    """

    def normalize(state: FirewallState) -> dict[str, Any]:
        raw_args = copy.deepcopy(state.get("args") or {})
        return {
            "args": raw_args,
            "args_hash": hash_json(raw_args),
            "idempotency_key": state.get("idempotency_key") or state["request_id"],
            "matched_rules": [],
            "risk": None,
            "approval": None,
            "result": None,
            "recheck": None,
            "error": None,
            "modifications": [],
            "status": "processing",
        }

    def enrich(state: FirewallState) -> dict[str, Any]:
        metadata = copy.deepcopy(state.get("metadata") or {})
        args = state.get("args") or {}
        metadata["agent"] = dict(metadata.get("agent") or {"id": state.get("agent_id")})
        metadata["user_id"] = state.get("user_id")
        metadata["sql"] = build_rule_env(
            args=args,
            tool=state.get("tool") or "",
            agent=metadata["agent"],
            user_id=state.get("user_id"),
            request=None,
        )["sql"]
        classification = str(metadata.get("data_classification") or "internal")
        tool_classification = _tool_meta(state).get("data_classification")
        if tool_classification and classification == "internal":
            classification = str(tool_classification)
        metadata["data_classification"] = classification
        metadata.setdefault("recent_activity", {})
        return {"metadata": metadata}

    def rules(state: FirewallState) -> dict[str, Any]:
        active = deps.policy_provider(state["tenant_id"])
        policy = active.policy if active else None
        version = active.version if active else None
        env = _env_for_state(state)
        result = evaluate_policy(
            policy,
            tenant_id=state["tenant_id"],
            raw_args=state.get("args") or {},
            env=env,
            usage_provider=deps.usage_provider,
            agent_id=state["agent_id"],
            now=deps.clock(),
            policy_version=version,
        )
        if result.decision == "deny":
            status = "denied"
        elif result.decision == "require_approval":
            status = "pending_approval"
        else:
            status = "allowed"
        return {
            "decision": result.decision,
            "reason": result.reason,
            "rule_id": result.rule_id,
            "policy_version": result.policy_version,
            "matched_rules": result.matched_rules,
            "approvers": result.approvers,
            "expires_in_seconds": result.expires_in_seconds,
            "needs_risk_judge": result.needs_risk_judge,
            "judge_config": result.judge_config,
            "effective_args": result.effective_args,
            "effective_args_hash": result.effective_args_hash,
            "modifications": result.modifications,
            "usage_entries": result.usage_entries,
            "status": status,
            "risk": None,
            "approval": None,
            "recheck": None,
            "error": None,
        }

    def risk_judge_node(state: FirewallState) -> dict[str, Any]:
        metadata = state.get("metadata") or {}
        judge_config = state.get("judge_config") or {}
        agent = _agent_meta(state)
        judge_input = RiskJudgeInput(
            request_id=state["request_id"],
            tenant_id=state["tenant_id"],
            tool=state["tool"],
            args_preview=redact_args(state.get("effective_args") or {}),
            args_hash=state["effective_args_hash"],
            matched_rules=state.get("matched_rules") or [],
            agent=agent,
            user_id=state.get("user_id"),
            data_classification=str(metadata.get("data_classification") or "internal"),
            approval_threshold=float(judge_config.get("approval_threshold", 0.6)),
            deny_threshold=float(judge_config.get("deny_threshold", 0.9)),
        )
        try:
            assessment: RiskAssessment = deps.risk_judge.assess(judge_input)
            score = float(assessment.score)
            if not math.isfinite(score) or score < 0.0 or score > 1.0:
                raise RiskJudgeError("risk score is outside [0, 1]")
            reasons = [str(reason)[:500] for reason in assessment.reasons][:8]
            judge_effect = judge_effect_for_score(score, judge_config)
            risk = {
                "score": score,
                "reasons": reasons,
                "judge_effect": judge_effect,
                "unavailable": False,
                "model": getattr(deps.risk_judge, "name", "risk_judge"),
                "thresholds": {
                    "approval": judge_config.get("approval_threshold", 0.6),
                    "deny": judge_config.get("deny_threshold", 0.9),
                },
            }
        except Exception as exc:  # any judge failure fails closed for writes
            logger.warning("Risk judge unavailable for %s: %s", state.get("request_id"), type(exc).__name__)
            risk = _fallback_risk(state, judge_config, exc)
        return {"risk": risk}

    def decide(state: FirewallState) -> dict[str, Any]:
        base: Effect = state.get("decision") or "deny"  # type: ignore[assignment]
        final: Effect = base
        risk = copy.deepcopy(state.get("risk")) if state.get("risk") else None
        judge_config = state.get("judge_config") or {}
        updates: dict[str, Any] = {}

        if risk is not None:
            judge_effect: Effect = risk.get("judge_effect") or "allow"  # type: ignore[assignment]
            escalated = EFFECT_RANK[judge_effect] > EFFECT_RANK[base]
            final = stricter(base, judge_effect)
            risk["escalated"] = escalated
            risk["final_decision"] = final
            updates["risk"] = risk

            if escalated:
                updates["decision"] = final
                reasons_text = "; ".join(risk.get("reasons") or [])[:500]
                score_text = f"{float(risk.get('score', 0.0)):.2f}"
                if final == "deny":
                    updates["reason"] = (
                        f"Risk judge denied the call (score {score_text}): {reasons_text}"
                    )
                    updates["status"] = "denied"
                    updates["usage_entries"] = []
                    updates["effective_args"] = copy.deepcopy(state.get("args") or {})
                    updates["effective_args_hash"] = state.get("args_hash") or hash_json(
                        state.get("args") or {}
                    )
                    updates["modifications"] = []
                elif final == "require_approval":
                    if not judge_config.get("approvers"):
                        # A judge-escalated write must never run without a way to approve it.
                        updates["decision"] = "deny"
                        updates["reason"] = (
                            "Risk judge escalated the call but no approvers are configured; denying"
                        )
                        updates["status"] = "denied"
                        updates["usage_entries"] = []
                        updates["effective_args"] = copy.deepcopy(state.get("args") or {})
                        updates["effective_args_hash"] = state.get("args_hash") or hash_json(
                            state.get("args") or {}
                        )
                        updates["modifications"] = []
                        final = "deny"
                    else:
                        updates["reason"] = (
                            f"Risk judge escalated the call (score {score_text}): {reasons_text}"
                        )
                        updates["status"] = "pending_approval"
                        updates["approvers"] = list(judge_config.get("approvers") or [])
                        updates["expires_in_seconds"] = int(
                            judge_config.get("expires_in_seconds") or 14_400
                        )
                if risk is not None:
                    risk["final_decision"] = final
                    updates["risk"] = risk

        if final == "deny":
            updates.setdefault("decision", "deny")
            updates.setdefault("status", "denied")
            # Denied calls never hold budget/rate reservations or modifications.
            if "usage_entries" not in updates:
                updates["usage_entries"] = []
                updates["effective_args"] = copy.deepcopy(state.get("args") or {})
                updates["effective_args_hash"] = state.get("args_hash") or hash_json(
                    state.get("args") or {}
                )
                updates["modifications"] = []
        elif final == "require_approval":
            updates.setdefault("decision", "require_approval")
            updates.setdefault("status", "pending_approval")
        else:
            updates.setdefault("decision", final)
            updates.setdefault("status", "allowed")
        return updates

    def approval(state: FirewallState) -> dict[str, Any]:
        payload = {
            "type": "approval_required",
            "request_id": state["request_id"],
            "tool": state["tool"],
            "reason": state.get("reason"),
            "rule_id": state.get("rule_id"),
            "args_hash": state.get("effective_args_hash"),
            "args_preview": redact_args(state.get("effective_args") or {}),
            "approvers": list(state.get("approvers") or []),
            "expires_in_seconds": state.get("expires_in_seconds") or 14_400,
            "policy_version": state.get("policy_version"),
            "risk": state.get("risk"),
        }
        # IMPORTANT: no side effects above this line. On resume LangGraph re-runs
        # this node from the top and interrupt() returns the resume payload.
        resume_value = interrupt(payload)
        if not isinstance(resume_value, dict):
            resume_value = {}
        raw_verdict = str(resume_value.get("verdict") or "").lower()
        verdict = "approve" if raw_verdict in {"approve", "approved"} else "reject"
        approval_record = {
            "approval_id": resume_value.get("approval_id")
            or "apr_" + state["request_id"].split("_", 1)[-1],
            "verdict": verdict,
            "approver_id": resume_value.get("approver_id"),
            "comment": resume_value.get("comment"),
            "decided_at": resume_value.get("decided_at"),
            "args_hash": state.get("effective_args_hash"),
            "policy_version": state.get("policy_version"),
        }
        if verdict == "approve":
            expected_hash = resume_value.get("args_hash")
            if expected_hash and expected_hash != state.get("effective_args_hash"):
                approval_record["binding_error"] = "approved args_hash does not match this call"
                return {
                    "approval": approval_record,
                    "status": "denied",
                    "decision": "deny",
                    "reason": (
                        "Approval binding mismatch: the approved argument hash does not match "
                        "this call; re-submit the call"
                    ),
                    "usage_entries": [],
                }
            return {"approval": approval_record, "status": "approved"}
        comment = resume_value.get("comment")
        reason = f"Rejected by {resume_value.get('approver_id') or 'approver'}"
        if comment:
            reason += f": {comment}"
        return {
            "approval": approval_record,
            "status": "rejected",
            "decision": "deny",
            "reason": reason[:1000],
            "usage_entries": [],
        }

    def recheck(state: FirewallState) -> dict[str, Any]:
        active = deps.policy_provider(state["tenant_id"])
        policy = active.policy if active else None
        version = active.version if active else None
        env = _env_for_state(state)
        result = evaluate_policy(
            policy,
            tenant_id=state["tenant_id"],
            raw_args=state.get("args") or {},
            env=env,
            usage_provider=deps.usage_provider,
            agent_id=state["agent_id"],
            now=deps.clock(),
            exclude_call_id=state["request_id"],
            policy_version=version,
        )
        detail: dict[str, Any] = {
            "policy_version": version,
            "decision": result.decision,
            "reason": result.reason,
            "rule_id": result.rule_id,
            "effective_args_hash": result.effective_args_hash,
            "matched_rules": result.matched_rules,
            "needs_risk_judge": result.needs_risk_judge,
        }
        block_reason: str | None = None
        state_args = state.get("args") or {}
        state_effective_args = state.get("effective_args") or {}
        state_integrity_ok = (
            hash_json(state_args) == state.get("args_hash")
            and hash_json(state_effective_args) == state.get("effective_args_hash")
        )
        approval_args_hash = (state.get("approval") or {}).get("args_hash")
        if not state_integrity_ok:
            block_reason = (
                "Approval binding failed: stored arguments no longer match their hash; "
                "re-submit the call"
            )
        elif approval_args_hash and approval_args_hash != state.get("effective_args_hash"):
            block_reason = (
                "Approval binding failed: arguments do not match the approved hash; "
                "re-submit the call"
            )
        elif result.effective_args_hash != state.get("effective_args_hash"):
            block_reason = (
                "Arguments or policy modifications changed after approval; "
                "the approval is no longer valid"
            )
        elif result.decision == "deny":
            block_reason = f"Policy changed after approval: {result.reason}"
        elif result.needs_risk_judge and version != state.get("policy_version"):
            block_reason = (
                "Policy changed after approval and now requires a fresh risk review; "
                "re-submit the call"
            )
        elif result.decision == "require_approval":
            same_rule = (
                version == state.get("policy_version")
                and result.rule_id == state.get("rule_id")
                and list(result.approvers) == list(state.get("approvers") or [])
            )
            if not same_rule:
                block_reason = "Policy changed after approval; re-submit for a fresh approval"

        if block_reason is not None:
            detail["allowed"] = False
            detail["block_reason"] = block_reason
            return {
                "decision": "deny",
                "status": "denied",
                "reason": block_reason,
                "rule_id": result.rule_id,
                "policy_version": version,
                "matched_rules": result.matched_rules,
                "recheck": detail,
                "usage_entries": [],
                "modifications": [],
                "effective_args": copy.deepcopy(state.get("args") or {}),
                "effective_args_hash": state.get("args_hash") or hash_json(state.get("args") or {}),
            }

        detail["allowed"] = True
        return {
            "recheck": detail,
            "usage_entries": result.usage_entries,
            "status": "rechecked",
        }

    def execute(state: FirewallState) -> dict[str, Any]:
        if deps.lifecycle is not None:
            claim = deps.lifecycle.begin_execution(
                tenant_id=state["tenant_id"], request_id=state["request_id"]
            )
            if not claim.proceed:
                return {
                    "status": claim.status or "succeeded",
                    "decision": claim.decision or state.get("decision"),
                    "result": claim.result,
                    "error": claim.error,
                    "execution_skipped": True,
                }
        outcome = deps.executor.execute(
            tool=state["tool"],
            args=state.get("effective_args") or {},
            idempotency_key=state.get("idempotency_key") or state["request_id"],
            call_id=state["request_id"],
            timeout_seconds=deps.tool_timeout_seconds,
        )
        status = str(getattr(outcome, "status", "failed"))
        output = getattr(outcome, "output", None)
        error = getattr(outcome, "error", None)
        if status not in {"succeeded", "failed", "unknown"}:
            status = "failed"
            error = error or "Tool executor returned an invalid status"
        return {
            "status": status,
            "result": output if status == "succeeded" else None,
            "error": error if status != "succeeded" else None,
        }

    def record(state: FirewallState) -> dict[str, Any]:
        status = state.get("status")
        if status in {None, "allowed", "approved", "rechecked", "processing"}:
            if state.get("decision") == "deny":
                return {"status": "denied"}
            return {
                "status": "failed",
                "error": state.get("error") or "Workflow ended without executing the tool",
            }
        return {}

    def after_rules(state: FirewallState) -> str:
        if state.get("decision") != "deny" and state.get("needs_risk_judge"):
            return "risk_judge"
        return "decide"

    def after_decide(state: FirewallState) -> str:
        if state.get("decision") == "deny":
            return "record"
        if state.get("decision") == "require_approval":
            return "approval"
        return "execute"

    def after_approval(state: FirewallState) -> str:
        return "recheck" if state.get("status") == "approved" else "record"

    def after_recheck(state: FirewallState) -> str:
        return "record" if state.get("decision") == "deny" else "execute"

    builder = StateGraph(FirewallState)
    builder.add_node("normalize", normalize)
    builder.add_node("enrich", enrich)
    builder.add_node("rules", rules)
    builder.add_node("risk_judge", risk_judge_node)
    builder.add_node("decide", decide)
    builder.add_node("approval", approval)
    builder.add_node("recheck", recheck)
    builder.add_node("execute", execute)
    builder.add_node("record", record)

    builder.add_edge(START, "normalize")
    builder.add_edge("normalize", "enrich")
    builder.add_edge("enrich", "rules")
    builder.add_conditional_edges(
        "rules", after_rules, {"risk_judge": "risk_judge", "decide": "decide"}
    )
    builder.add_edge("risk_judge", "decide")
    builder.add_conditional_edges(
        "decide",
        after_decide,
        {"approval": "approval", "execute": "execute", "record": "record"},
    )
    builder.add_conditional_edges(
        "approval", after_approval, {"recheck": "recheck", "record": "record"}
    )
    builder.add_conditional_edges(
        "recheck", after_recheck, {"execute": "execute", "record": "record"}
    )
    builder.add_edge("execute", "record")
    builder.add_edge("record", END)

    return builder.compile(checkpointer=checkpointer, name="agent-firewall")
