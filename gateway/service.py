"""Application service: orchestration of policy, workflow, persistence, approvals and audit."""

from __future__ import annotations

import copy
import logging
import re
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Any

from langgraph.types import Command
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from engine.context import build_rule_env
from engine.graph import ActivePolicy, ExecutionClaim
from engine.policies import (
    EFFECT_RANK,
    InMemoryUsageProvider,
    Policy,
    PolicyValidationError,
    build_sql_env,
    canonical_policy_yaml,
    evaluate_policy,
    load_policy_yaml,
)
from engine.risk import RiskJudge
from engine.serialization import hash_json, redact_args, sha256_text
from engine.timeutil import ensure_utc, to_iso, utcnow
from executor.base import ToolExecutor
from gateway.audit import (
    append_event,
    count_events,
    events_to_csv,
    search_events,
    serialize_event,
    verify_chain,
)
from gateway.auth import Principal
from gateway.config import Settings
from gateway.db import (
    Agent,
    Approval,
    PolicyRecord,
    RuleUsage,
    Tool,
    ToolCall,
)
from gateway.errors import ApiError
from gateway.schemas import (
    ApprovalDecisionRequest,
    PolicySimulateRequest,
    ToolCallRequest,
)
from gateway.security import (
    Encryptor,
    approval_id_for,
    new_id,
    request_fingerprint,
    validate_tool_args,
)

logger = logging.getLogger(__name__)

_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")
_TERMINAL_STATUSES = {"succeeded", "failed", "unknown", "denied", "rejected", "expired"}
_APPROVAL_FILTER_STATUSES = {"pending", "approved", "rejected", "expired", "all"}


@lru_cache(maxsize=256)
def _parse_policy_body(body: str) -> Policy:
    return load_policy_yaml(body)


class FirewallService:
    def __init__(
        self,
        *,
        settings: Settings,
        session_factory: sessionmaker[Session],
        encryptor: Encryptor,
        executor: ToolExecutor,
        risk_judge: RiskJudge,
        graph: Any = None,
    ) -> None:
        self.settings = settings
        self._session_factory = session_factory
        self.encryptor = encryptor
        self.executor = executor
        self.risk_judge = risk_judge
        self.graph = graph

    # ------------------------------------------------------------------
    # Policy provider (called by graph nodes)
    # ------------------------------------------------------------------

    def get_active_policy(self, tenant_id: str) -> ActivePolicy | None:
        with self._session_factory() as session:
            row = session.scalar(
                select(PolicyRecord)
                .where(PolicyRecord.tenant_id == tenant_id, PolicyRecord.active.is_(True))
                .order_by(PolicyRecord.version.desc())
                .limit(1)
            )
            if row is None:
                return None
            policy = _parse_policy_body(row.body)
            return ActivePolicy(version=row.version, policy=policy, policy_id=row.id)

    # ------------------------------------------------------------------
    # Idempotency / row helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _find_idempotent_call(
        session: Session, principal: Principal, idempotency_key: str
    ) -> ToolCall | None:
        return session.scalar(
            select(ToolCall).where(
                ToolCall.tenant_id == principal.tenant_id,
                ToolCall.agent_id == principal.id,
                ToolCall.idempotency_key == idempotency_key,
            )
        )

    @staticmethod
    def _get_call_row(session: Session, tenant_id: str, request_id: str) -> ToolCall | None:
        return session.scalar(
            select(ToolCall).where(ToolCall.tenant_id == tenant_id, ToolCall.id == request_id)
        )

    @staticmethod
    def _decrypt_field(encryptor: Encryptor, token: str | None) -> Any:
        if not token:
            return None
        return encryptor.decrypt_json(token)

    def _decrypt_result(self, call: ToolCall) -> dict[str, Any] | None:
        try:
            value = self._decrypt_field(self.encryptor, call.result_encrypted)
            return value if isinstance(value, dict) else None
        except ValueError:
            logger.error("Could not decrypt result for call %s", call.id)
            return None

    def _decrypt_args(self, call: ToolCall) -> dict[str, Any]:
        value = self._decrypt_field(self.encryptor, call.args_encrypted)
        return value if isinstance(value, dict) else {}

    def _decrypt_effective_args(self, call: ToolCall) -> dict[str, Any] | None:
        if not call.effective_args_encrypted:
            return None
        value = self._decrypt_field(self.encryptor, call.effective_args_encrypted)
        return value if isinstance(value, dict) else None

    # ------------------------------------------------------------------
    # Execution lifecycle hook used by the graph
    # ------------------------------------------------------------------

    def begin_execution(self, *, tenant_id: str, request_id: str) -> ExecutionClaim:
        """Atomically move a call into ``executing``; terminal calls return their stored result."""
        now = utcnow()
        with self._session_factory() as session:
            call = self._get_call_row(session, tenant_id, request_id)
            if call is None:
                return ExecutionClaim(proceed=False, status="failed", error="Unknown call")

            if call.status in _TERMINAL_STATUSES:
                return ExecutionClaim(
                    proceed=False,
                    status=call.status,
                    decision=call.decision,
                    result=self._decrypt_result(call) if call.status == "succeeded" else None,
                    error=call.error,
                    reason=call.reason,
                )

            result = session.execute(
                update(ToolCall)
                .where(
                    ToolCall.tenant_id == tenant_id,
                    ToolCall.id == request_id,
                    ToolCall.status.in_(("processing", "approved", "rechecked")),
                )
                .values(status="executing", updated_at=now)
                .execution_options(synchronize_session=False)
            )
            if result.rowcount == 1:
                session.commit()
                return ExecutionClaim(proceed=True)

            session.rollback()
            session.expire_all()
            call = self._get_call_row(session, tenant_id, request_id)
            if call is None:
                return ExecutionClaim(proceed=False, status="failed", error="Unknown call")
            if call.status == "executing":
                return ExecutionClaim(
                    proceed=False,
                    status="unknown",
                    decision=call.decision,
                    error=(
                        "Call is already executing elsewhere; outcome is unknown and must be "
                        "reconciled before retrying"
                    ),
                )
            if call.status in _TERMINAL_STATUSES:
                return ExecutionClaim(
                    proceed=False,
                    status=call.status,
                    decision=call.decision,
                    result=self._decrypt_result(call) if call.status == "succeeded" else None,
                    error=call.error,
                    reason=call.reason,
                )
            return ExecutionClaim(
                proceed=False,
                status="failed",
                decision=call.decision,
                error=f"Call cannot be executed from status '{call.status}'",
            )

    # ------------------------------------------------------------------
    # Serialization
    # ------------------------------------------------------------------

    @staticmethod
    def _can_reveal(principal: Principal, call: ToolCall) -> bool:
        if principal.is_agent:
            return principal.id == call.agent_id
        return principal.role != "auditor"

    def _approval_for_call(self, session: Session, call: ToolCall) -> Approval | None:
        if call.approval_id:
            approval = session.get(Approval, call.approval_id)
            if approval is not None and approval.tenant_id == call.tenant_id:
                return approval
        return session.scalar(
            select(Approval).where(
                Approval.tenant_id == call.tenant_id, Approval.call_id == call.id
            )
        )

    def _serialize_call(
        self, session: Session, call: ToolCall, *, reveal: bool = False
    ) -> dict[str, Any]:
        result = self._decrypt_result(call)
        approval = self._approval_for_call(session, call)
        data: dict[str, Any] = {
            "request_id": call.id,
            "status": call.status,
            "decision": call.decision,
            "reason": call.reason,
            "rule_id": call.rule_id,
            "policy_version": call.policy_version,
            "matched_rules": call.matched_rules or [],
            "risk": call.risk,
            "approval_id": call.approval_id,
            "approvers": list(approval.required_roles or []) if approval is not None else [],
            "expires_at": to_iso(ensure_utc(approval.expires_at)) if approval is not None else None,
            "args_hash": call.args_hash,
            "effective_args_hash": call.effective_args_hash,
            "args_preview": call.args_preview,
            "effective_args_preview": call.effective_args_preview,
            "args": None,
            "effective_args": None,
            "result": None,
            "result_preview": None,
            "error": call.error,
            "recheck": call.recheck,
            "created_at": to_iso(ensure_utc(call.created_at)),
            "updated_at": to_iso(ensure_utc(call.updated_at)),
        }
        if reveal:
            data["args"] = self._decrypt_args(call)
            data["effective_args"] = self._decrypt_effective_args(call)
            data["result"] = result
        elif result is not None:
            data["result_preview"] = redact_args(result)
        return data

    def _serialize_summary(self, session: Session, call: ToolCall) -> dict[str, Any]:
        del session
        result = self._decrypt_result(call)
        return {
            "request_id": call.id,
            "agent_id": call.agent_id,
            "user_id": call.user_id,
            "tool": call.tool_name,
            "status": call.status,
            "decision": call.decision,
            "reason": call.reason,
            "rule_id": call.rule_id,
            "policy_version": call.policy_version,
            "approval_id": call.approval_id,
            "args_preview": call.args_preview,
            "effective_args_preview": call.effective_args_preview,
            "args_hash": call.args_hash,
            "effective_args_hash": call.effective_args_hash,
            "result_preview": redact_args(result) if result is not None else None,
            "error": call.error,
            "created_at": to_iso(ensure_utc(call.created_at)),
            "updated_at": to_iso(ensure_utc(call.updated_at)),
        }

    def _serialize_approval(
        self, approval: Approval, call: ToolCall, principal: Principal
    ) -> dict[str, Any]:
        required = list(approval.required_roles or [])
        allowed = (
            approval.status == "pending"
            and principal.is_operator
            and principal.role in required
            and principal.id != call.user_id
            and principal.id != call.agent_id
        )
        return {
            "approval_id": approval.id,
            "request_id": call.id,
            "status": approval.status,
            "verdict": approval.verdict,
            "approver_id": approval.approver_id,
            "comment": approval.comment,
            "required_roles": required,
            "allowed": allowed,
            "reason": approval.reason,
            "rule_id": approval.rule_id,
            "policy_version": approval.policy_version,
            "args_hash": approval.args_hash,
            "expires_at": to_iso(ensure_utc(approval.expires_at)),
            "created_at": to_iso(ensure_utc(approval.created_at)),
            "decided_at": to_iso(ensure_utc(approval.decided_at))
            if approval.decided_at is not None
            else None,
            "tool": call.tool_name,
            "agent_id": call.agent_id,
            "user_id": call.user_id,
            "args_preview": call.args_preview,
            "effective_args_preview": call.effective_args_preview,
        }

    # ------------------------------------------------------------------
    # Usage reservations
    # ------------------------------------------------------------------

    @staticmethod
    def _replace_usage(
        session: Session, call: ToolCall, entries: list[dict[str, Any]], now: datetime
    ) -> None:
        session.execute(
            delete(RuleUsage).where(
                RuleUsage.tenant_id == call.tenant_id, RuleUsage.call_id == call.id
            )
        )
        seen: set[str] = set()
        for entry in entries:
            rule_id = str(entry.get("rule_id") or "")
            if not rule_id or rule_id in seen:
                continue
            seen.add(rule_id)
            raw_amount = entry.get("amount")
            amount: float | None = None
            if (
                isinstance(raw_amount, (int, float))
                and not isinstance(raw_amount, bool)
                and raw_amount >= 0
            ):
                amount = float(raw_amount)
            session.add(
                RuleUsage(
                    tenant_id=call.tenant_id,
                    rule_id=rule_id,
                    agent_id=call.agent_id,
                    call_id=call.id,
                    amount=amount,
                    created_at=now,
                )
            )
        session.flush()

    # ------------------------------------------------------------------
    # State application, pending persistence and finalization
    # ------------------------------------------------------------------

    def _apply_state_to_call(self, call: ToolCall, state: dict[str, Any], now: datetime) -> None:
        if "decision" in state and state.get("decision") is not None:
            call.decision = str(state["decision"])
        if "reason" in state and state.get("reason") is not None:
            call.reason = str(state["reason"])[:4000]
        if "rule_id" in state:
            call.rule_id = state.get("rule_id")
        if "policy_version" in state:
            call.policy_version = state.get("policy_version")
        if "matched_rules" in state:
            call.matched_rules = state.get("matched_rules") or []
        if "risk" in state:
            call.risk = state.get("risk")
        if "recheck" in state:
            call.recheck = state.get("recheck")
        if isinstance(state.get("effective_args"), dict):
            effective = state["effective_args"]
            call.effective_args_encrypted = self.encryptor.encrypt_json(effective)
            call.effective_args_preview = redact_args(effective)
        if state.get("effective_args_hash"):
            call.effective_args_hash = str(state["effective_args_hash"])
        approval = state.get("approval")
        if isinstance(approval, dict) and approval.get("approval_id"):
            call.approval_id = str(approval["approval_id"])
        call.updated_at = now

    def _decision_payload(self, state: dict[str, Any]) -> dict[str, Any]:
        return {
            "decision": state.get("decision"),
            "reason": state.get("reason"),
            "rule_id": state.get("rule_id"),
            "policy_version": state.get("policy_version"),
            "matched_rules": state.get("matched_rules") or [],
            "risk": state.get("risk"),
            "args_hash": state.get("args_hash"),
            "effective_args_hash": state.get("effective_args_hash"),
            "modifications": state.get("modifications") or [],
        }

    def _persist_pending(
        self, session: Session, call: ToolCall, state: dict[str, Any], now: datetime
    ) -> None:
        approval_id = approval_id_for(call.id)
        expires_in = int(state.get("expires_in_seconds") or 14_400)
        expires_at = now + timedelta(seconds=expires_in)
        approvers = list(state.get("approvers") or [])
        args_hash = state.get("effective_args_hash") or hash_json(state.get("args") or {})
        reason = str(state.get("reason") or "")

        approval = session.get(Approval, approval_id)
        if approval is None:
            approval = Approval(
                id=approval_id,
                tenant_id=call.tenant_id,
                call_id=call.id,
                status="pending",
                verdict=None,
                approver_id=None,
                comment=None,
                args_hash=args_hash,
                policy_version=state.get("policy_version"),
                rule_id=state.get("rule_id"),
                required_roles=approvers,
                reason=reason,
                expires_at=expires_at,
                created_at=now,
            )
            session.add(approval)
        else:
            approval.status = "pending"
            approval.verdict = None
            approval.approver_id = None
            approval.comment = None
            approval.args_hash = args_hash
            approval.policy_version = state.get("policy_version")
            approval.rule_id = state.get("rule_id")
            approval.required_roles = approvers
            approval.reason = reason
            approval.expires_at = expires_at

        self._apply_state_to_call(call, state, now)
        call.status = "pending_approval"
        call.decision = "require_approval"
        call.approval_id = approval_id
        call.result_encrypted = None
        call.error = None
        self._replace_usage(session, call, state.get("usage_entries") or [], now)
        session.flush()

        append_event(
            session,
            tenant_id=call.tenant_id,
            event_type="policy.decision",
            payload=self._decision_payload(state),
            call_id=call.id,
            created_at=now,
        )
        append_event(
            session,
            tenant_id=call.tenant_id,
            event_type="approval.requested",
            payload={
                "approval_id": approval_id,
                "rule_id": state.get("rule_id"),
                "reason": reason,
                "required_roles": approvers,
                "expires_at": to_iso(expires_at),
                "args_hash": args_hash,
                "policy_version": state.get("policy_version"),
            },
            call_id=call.id,
            created_at=now,
        )

    def _finalize_call(
        self,
        session: Session,
        call: ToolCall,
        state: dict[str, Any],
        now: datetime,
        *,
        emit_decision: bool,
    ) -> None:
        status = state.get("status")
        if status in {None, "allowed", "approved", "rechecked", "processing", "pending_approval"}:
            if state.get("decision") == "require_approval" and status == "pending_approval":
                self._persist_pending(session, call, state, now)
                return
            status = "denied" if state.get("decision") == "deny" else "failed"
        status = str(status)
        already_terminal = call.status in _TERMINAL_STATUSES

        self._apply_state_to_call(call, state, now)
        call.status = status
        call.error = state.get("error") if status != "succeeded" else None
        result = state.get("result") if status == "succeeded" else None
        if status == "succeeded" and isinstance(result, dict):
            call.result_encrypted = self.encryptor.encrypt_json(result)
        elif status in {"failed", "unknown", "denied", "rejected", "expired"}:
            call.result_encrypted = None

        keep_usage = status in {"succeeded", "unknown"}
        self._replace_usage(session, call, (state.get("usage_entries") or []) if keep_usage else [], now)

        if already_terminal:
            return

        if emit_decision:
            append_event(
                session,
                tenant_id=call.tenant_id,
                event_type="policy.decision",
                payload=self._decision_payload(state),
                call_id=call.id,
                created_at=now,
            )
        recheck = state.get("recheck")
        if isinstance(recheck, dict):
            append_event(
                session,
                tenant_id=call.tenant_id,
                event_type="policy.recheck",
                payload=recheck,
                call_id=call.id,
                created_at=now,
            )

        if status == "succeeded":
            append_event(
                session,
                tenant_id=call.tenant_id,
                event_type="call.executed",
                payload={
                    "status": "succeeded",
                    "tool": call.tool_name,
                    "effective_args_hash": call.effective_args_hash,
                    "result_preview": redact_args(result or {}),
                },
                call_id=call.id,
                created_at=now,
            )
        elif status == "unknown":
            append_event(
                session,
                tenant_id=call.tenant_id,
                event_type="call.unknown",
                payload={
                    "status": "unknown",
                    "tool": call.tool_name,
                    "error": call.error,
                    "effective_args_hash": call.effective_args_hash,
                },
                call_id=call.id,
                created_at=now,
            )
        elif status == "failed":
            append_event(
                session,
                tenant_id=call.tenant_id,
                event_type="call.failed",
                payload={
                    "status": "failed",
                    "tool": call.tool_name,
                    "error": call.error,
                    "effective_args_hash": call.effective_args_hash,
                },
                call_id=call.id,
                created_at=now,
            )
        elif status in {"denied", "rejected", "expired"}:
            append_event(
                session,
                tenant_id=call.tenant_id,
                event_type="call.denied",
                payload={
                    "status": status,
                    "reason": state.get("reason") or call.reason,
                    "rule_id": call.rule_id,
                    "policy_version": call.policy_version,
                    "approval_id": call.approval_id,
                    "effective_args_hash": call.effective_args_hash,
                },
                call_id=call.id,
                created_at=now,
            )

    # ------------------------------------------------------------------
    # Expiry
    # ------------------------------------------------------------------

    def _expire_one(self, session: Session, approval: Approval, call: ToolCall, now: datetime) -> None:
        approval.status = "expired"
        call.status = "expired"
        call.updated_at = now
        self._replace_usage(session, call, [], now)
        append_event(
            session,
            tenant_id=call.tenant_id,
            event_type="approval.expired",
            payload={
                "approval_id": approval.id,
                "expired_at": to_iso(ensure_utc(approval.expires_at)),
                "rule_id": approval.rule_id,
                "args_hash": approval.args_hash,
            },
            call_id=call.id,
            created_at=now,
        )
        append_event(
            session,
            tenant_id=call.tenant_id,
            event_type="call.denied",
            payload={
                "status": "expired",
                "reason": "Approval request expired",
                "rule_id": approval.rule_id,
                "policy_version": approval.policy_version,
                "approval_id": approval.id,
                "effective_args_hash": call.effective_args_hash,
            },
            call_id=call.id,
            created_at=now,
        )

    def _expire_due_approvals(self, session: Session, tenant_id: str, now: datetime) -> int:
        pending = list(
            session.scalars(
                select(Approval).where(
                    Approval.tenant_id == tenant_id, Approval.status == "pending"
                )
            ).all()
        )
        expired = 0
        for approval in pending:
            if ensure_utc(approval.expires_at) > now:
                continue
            call = self._get_call_row(session, tenant_id, approval.call_id)
            if call is None or call.status != "pending_approval":
                continue
            self._expire_one(session, approval, call, now)
            expired += 1
        if expired:
            session.flush()
        return expired

    # ------------------------------------------------------------------
    # Tool calls
    # ------------------------------------------------------------------

    def submit_tool_call(
        self,
        principal: Principal,
        request: ToolCallRequest,
        *,
        header_idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if not principal.is_agent:
            raise ApiError(403, "forbidden", "An agent API key is required to submit tool calls")

        header_key = header_idempotency_key.strip() if header_idempotency_key else None
        body_key = request.idempotency_key.strip() if request.idempotency_key else None
        if header_key and body_key and header_key != body_key:
            raise ApiError(
                422,
                "idempotency_key_mismatch",
                "Idempotency-Key header and idempotency_key body field differ",
            )
        idem = header_key or body_key
        if idem is not None and not _IDEMPOTENCY_RE.match(idem):
            raise ApiError(
                422,
                "invalid_idempotency_key",
                "idempotency_key must be 1-128 characters of letters, digits, '_', '-', '.', or ':'",
            )

        now = utcnow()
        args = copy.deepcopy(request.args)
        request_hash = request_fingerprint(request.tool, args, request.user_id)

        with self._session_factory() as session:
            tool = session.scalar(
                select(Tool).where(
                    Tool.tenant_id == principal.tenant_id, Tool.name == request.tool
                )
            )
            if tool is None:
                raise ApiError(
                    404,
                    "tool_not_found",
                    f"Tool '{request.tool}' is not registered for this tenant",
                )
            errors = validate_tool_args(tool.args_schema, args)
            if errors:
                raise ApiError(
                    422,
                    "invalid_arguments",
                    "Tool arguments failed schema validation",
                    details={"errors": errors},
                )

            if idem is not None:
                existing = self._find_idempotent_call(session, principal, idem)
                if existing is not None:
                    return self._replay_idempotent(session, existing, request_hash, principal, now)

            request_id = new_id("req_", nbytes=8)
            agent = session.get(Agent, principal.id)
            call = ToolCall(
                id=request_id,
                tenant_id=principal.tenant_id,
                agent_id=principal.id,
                user_id=request.user_id,
                tool_id=tool.id,
                tool_name=tool.name,
                data_classification=tool.data_classification,
                args_encrypted=self.encryptor.encrypt_json(args),
                args_hash=hash_json(args),
                args_preview=redact_args(args),
                request_hash=request_hash,
                status="processing",
                idempotency_key=idem,
                matched_rules=[],
                created_at=now,
                updated_at=now,
            )
            session.add(call)
            try:
                session.flush()
            except IntegrityError as exc:
                session.rollback()
                if idem is not None:
                    existing = self._find_idempotent_call(session, principal, idem)
                    if existing is not None:
                        return self._replay_idempotent(
                            session, existing, request_hash, principal, now
                        )
                raise ApiError(409, "conflict", "Could not create the call; retry") from exc

            append_event(
                session,
                tenant_id=principal.tenant_id,
                event_type="call.received",
                payload={
                    "tool": tool.name,
                    "args_hash": call.args_hash,
                    "args_preview": call.args_preview,
                    "user_id": request.user_id,
                    "idempotency_key": idem,
                },
                call_id=request_id,
                created_at=now,
            )
            recent_activity = self._recent_activity(session, principal, request_id, now)
            metadata = {
                "agent": {
                    "id": principal.id,
                    "name": agent.name if agent is not None else principal.name,
                    "owner": agent.owner if agent is not None else "",
                },
                "tool_meta": {
                    "name": tool.name,
                    "risk_tier": tool.risk_tier,
                    "read_only": bool(tool.read_only),
                    "data_classification": tool.data_classification,
                },
                "data_classification": tool.data_classification,
                "recent_activity": recent_activity,
            }
            session.commit()

        initial_state = {
            "request_id": request_id,
            "tenant_id": principal.tenant_id,
            "agent_id": principal.id,
            "user_id": request.user_id,
            "tool": request.tool,
            "args": args,
            "idempotency_key": request_id,
            "metadata": metadata,
        }
        config = {"configurable": {"thread_id": request_id}}
        try:
            graph_result = self.graph.invoke(initial_state, config)
        except Exception as exc:
            logger.exception("Workflow failed while submitting call %s", request_id)
            self._mark_workflow_failure(tenant_id=principal.tenant_id, request_id=request_id)
            raise ApiError(
                503,
                "workflow_failed",
                "The decision workflow failed; the call was not allowed to execute",
                details={"request_id": request_id},
            ) from exc

        now2 = utcnow()
        with self._session_factory() as session:
            call = self._get_call_row(session, principal.tenant_id, request_id)
            if call is None:  # pragma: no cover - defensive
                raise ApiError(500, "internal_error", "Call disappeared during processing")
            if graph_result.get("__interrupt__"):
                self._persist_pending(session, call, graph_result, now2)
            else:
                self._finalize_call(session, call, graph_result, now2, emit_decision=True)
            session.commit()
            return self._serialize_call(session, call, reveal=True)

    def _replay_idempotent(
        self,
        session: Session,
        existing: ToolCall,
        request_hash: str,
        principal: Principal,
        now: datetime,
    ) -> dict[str, Any]:
        if existing.request_hash != request_hash:
            raise ApiError(
                409,
                "idempotency_conflict",
                "This idempotency_key was already used with different tool arguments",
                details={"request_id": existing.id},
            )
        self._expire_due_approvals(session, principal.tenant_id, now)
        session.commit()
        return self._serialize_call(session, existing, reveal=True)

    def _recent_activity(
        self, session: Session, principal: Principal, request_id: str, now: datetime
    ) -> dict[str, Any]:
        since = now - timedelta(hours=1)
        count = session.scalar(
            select(func.count(ToolCall.id)).where(
                ToolCall.tenant_id == principal.tenant_id,
                ToolCall.agent_id == principal.id,
                ToolCall.id != request_id,
                ToolCall.created_at >= since,
            )
        )
        return {"calls_last_hour": int(count or 0)}

    def _mark_workflow_failure(self, *, tenant_id: str, request_id: str) -> None:
        now = utcnow()
        with self._session_factory() as session:
            call = self._get_call_row(session, tenant_id, request_id)
            if call is None or call.status in _TERMINAL_STATUSES:
                return
            previous = call.status
            status = "unknown" if previous in {"approved", "executing"} else "failed"
            call.status = status
            call.error = (
                "Workflow interrupted during execution; outcome is unknown and must be reconciled"
                if status == "unknown"
                else "Decision workflow failed before execution"
            )
            call.updated_at = now
            if status == "failed":
                self._replace_usage(session, call, [], now)
            append_event(
                session,
                tenant_id=tenant_id,
                event_type="call.unknown" if status == "unknown" else "call.failed",
                payload={
                    "status": status,
                    "tool": call.tool_name,
                    "error": call.error,
                    "effective_args_hash": call.effective_args_hash,
                },
                call_id=call.id,
                created_at=now,
            )
            session.commit()

    def get_call(self, principal: Principal, request_id: str) -> dict[str, Any]:
        now = utcnow()
        with self._session_factory() as session:
            self._expire_due_approvals(session, principal.tenant_id, now)
            call = self._get_call_row(session, principal.tenant_id, request_id)
            if call is None:
                session.commit()
                raise ApiError(404, "call_not_found", "Tool call not found")
            if principal.is_agent and call.agent_id != principal.id:
                session.commit()
                raise ApiError(404, "call_not_found", "Tool call not found")
            session.commit()
            return self._serialize_call(session, call, reveal=self._can_reveal(principal, call))

    def list_calls(
        self,
        principal: Principal,
        *,
        status: str | None = None,
        tool: str | None = None,
        agent_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        if not principal.is_operator:
            raise ApiError(403, "forbidden", "Operator credentials are required")
        now = utcnow()
        with self._session_factory() as session:
            self._expire_due_approvals(session, principal.tenant_id, now)
            session.commit()
            conditions = [ToolCall.tenant_id == principal.tenant_id]
            if status:
                conditions.append(ToolCall.status == status)
            if tool:
                conditions.append(ToolCall.tool_name == tool)
            if agent_id:
                conditions.append(ToolCall.agent_id == agent_id)
            total = int(
                session.scalar(select(func.count(ToolCall.id)).where(*conditions)) or 0
            )
            rows = list(
                session.scalars(
                    select(ToolCall)
                    .where(*conditions)
                    .order_by(ToolCall.created_at.desc(), ToolCall.id.desc())
                    .limit(limit)
                    .offset(offset)
                ).all()
            )
            return {
                "items": [self._serialize_summary(session, call) for call in rows],
                "total": total,
                "limit": limit,
                "offset": offset,
            }

    # ------------------------------------------------------------------
    # Approvals
    # ------------------------------------------------------------------

    def _find_approval(self, session: Session, tenant_id: str, identifier: str) -> Approval | None:
        return session.scalar(
            select(Approval).where(
                Approval.tenant_id == tenant_id,
                or_(Approval.id == identifier, Approval.call_id == identifier),
            )
        )

    def list_approvals(
        self,
        principal: Principal,
        *,
        status: str = "pending",
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        if not principal.is_operator:
            raise ApiError(403, "forbidden", "Operator credentials are required")
        if status not in _APPROVAL_FILTER_STATUSES:
            raise ApiError(
                422,
                "invalid_status",
                f"status must be one of: {', '.join(sorted(_APPROVAL_FILTER_STATUSES))}",
            )
        now = utcnow()
        with self._session_factory() as session:
            self._expire_due_approvals(session, principal.tenant_id, now)
            session.commit()
            conditions = [Approval.tenant_id == principal.tenant_id]
            if status != "all":
                conditions.append(Approval.status == status)
            total = int(
                session.scalar(select(func.count(Approval.id)).where(*conditions)) or 0
            )
            order = (
                (Approval.expires_at.asc(), Approval.created_at.asc())
                if status == "pending"
                else (Approval.created_at.desc(),)
            )
            approvals = list(
                session.scalars(
                    select(Approval)
                    .where(*conditions)
                    .order_by(*order)
                    .limit(limit)
                    .offset(offset)
                ).all()
            )
            items: list[dict[str, Any]] = []
            for approval in approvals:
                call = self._get_call_row(session, principal.tenant_id, approval.call_id)
                if call is None:
                    continue
                items.append(self._serialize_approval(approval, call, principal))
            return {"items": items, "total": total, "limit": limit, "offset": offset}

    def get_approval(self, principal: Principal, identifier: str) -> dict[str, Any]:
        if not principal.is_operator:
            raise ApiError(403, "forbidden", "Operator credentials are required")
        now = utcnow()
        with self._session_factory() as session:
            self._expire_due_approvals(session, principal.tenant_id, now)
            approval = self._find_approval(session, principal.tenant_id, identifier)
            if approval is None:
                session.commit()
                raise ApiError(404, "approval_not_found", "Approval not found")
            call = self._get_call_row(session, principal.tenant_id, approval.call_id)
            if call is None:
                session.commit()
                raise ApiError(404, "approval_not_found", "Approval not found")
            session.commit()
            return self._serialize_approval(approval, call, principal)

    def decide_approval(
        self,
        principal: Principal,
        identifier: str,
        decision: ApprovalDecisionRequest,
    ) -> dict[str, Any]:
        if not principal.is_operator:
            raise ApiError(403, "forbidden", "Operator credentials are required")
        now = utcnow()
        with self._session_factory() as session:
            self._expire_due_approvals(session, principal.tenant_id, now)
            approval = self._find_approval(session, principal.tenant_id, identifier)
            if approval is None:
                session.commit()
                raise ApiError(404, "approval_not_found", "Approval not found")
            call = self._get_call_row(session, principal.tenant_id, approval.call_id)
            if call is None:
                session.commit()
                raise ApiError(404, "approval_not_found", "Approval not found")

            if approval.status != "pending":
                session.commit()
                code = "approval_expired" if approval.status == "expired" else "approval_not_pending"
                raise ApiError(
                    409,
                    code,
                    f"Approval is already {approval.status}",
                    details={"status": approval.status, "request_id": call.id},
                )

            required = list(approval.required_roles or [])
            if principal.role not in required:
                session.rollback()
                raise ApiError(
                    403,
                    "forbidden",
                    "Your role is not allowed to decide this approval",
                    details={"required_roles": required},
                )
            if principal.id == call.user_id or principal.id == call.agent_id:
                session.rollback()
                raise ApiError(
                    403,
                    "separation_of_duties",
                    "The requesting agent or end user cannot approve their own call",
                )

            new_status = "approved" if decision.verdict == "approve" else "rejected"
            claim = session.execute(
                update(Approval)
                .where(
                    Approval.tenant_id == principal.tenant_id,
                    Approval.id == approval.id,
                    Approval.status == "pending",
                )
                .values(
                    status=new_status,
                    verdict=decision.verdict,
                    approver_id=principal.id,
                    comment=decision.comment,
                    decided_at=now,
                )
                .execution_options(synchronize_session=False)
            )
            if claim.rowcount != 1:
                session.rollback()
                raise ApiError(
                    409, "approval_not_pending", "Approval was decided by another request"
                )
            session.refresh(approval)
            session.refresh(call)

            if new_status == "rejected":
                call.status = "rejected"
                call.updated_at = now
                self._replace_usage(session, call, [], now)
                append_event(
                    session,
                    tenant_id=principal.tenant_id,
                    event_type="approval.rejected",
                    payload={
                        "approval_id": approval.id,
                        "approver_id": principal.id,
                        "comment": decision.comment,
                        "args_hash": approval.args_hash,
                        "rule_id": approval.rule_id,
                        "policy_version": approval.policy_version,
                    },
                    call_id=call.id,
                    created_at=now,
                )
                append_event(
                    session,
                    tenant_id=principal.tenant_id,
                    event_type="call.denied",
                    payload={
                        "status": "rejected",
                        "reason": "Rejected by approver",
                        "rule_id": approval.rule_id,
                        "policy_version": approval.policy_version,
                        "approval_id": approval.id,
                        "approver_id": principal.id,
                        "comment": decision.comment,
                        "effective_args_hash": call.effective_args_hash,
                    },
                    call_id=call.id,
                    created_at=now,
                )
                session.commit()
                return self._serialize_call(session, call, reveal=True)

            call.status = "approved"
            call.updated_at = now
            append_event(
                session,
                tenant_id=principal.tenant_id,
                event_type="approval.approved",
                payload={
                    "approval_id": approval.id,
                    "approver_id": principal.id,
                    "comment": decision.comment,
                    "args_hash": approval.args_hash,
                    "rule_id": approval.rule_id,
                    "policy_version": approval.policy_version,
                    "requested_by": call.agent_id,
                    "user_id": call.user_id,
                },
                call_id=call.id,
                created_at=now,
            )
            session.commit()
            call_id = call.id
            resume_value = {
                "verdict": "approve",
                "approver_id": principal.id,
                "comment": decision.comment,
                "approval_id": approval.id,
                "args_hash": approval.args_hash,
                "decided_at": to_iso(now),
            }

        tenant_id = principal.tenant_id
        try:
            graph_result = self.graph.invoke(
                Command(resume=resume_value), {"configurable": {"thread_id": call_id}}
            )
        except Exception as exc:
            logger.exception("Workflow resume failed for call %s", call_id)
            self._mark_workflow_failure(tenant_id=tenant_id, request_id=call_id)
            raise ApiError(
                503,
                "workflow_resume_failed",
                "Workflow resume failed; the call outcome is unknown and needs reconciliation",
                details={"request_id": call_id, "status": "unknown"},
            ) from exc

        now2 = utcnow()
        with self._session_factory() as session:
            call = self._get_call_row(session, tenant_id, call_id)
            if call is None:  # pragma: no cover - defensive
                raise ApiError(500, "internal_error", "Call disappeared during approval")
            if graph_result.get("__interrupt__"):
                self._persist_pending(session, call, graph_result, now2)
            else:
                self._finalize_call(session, call, graph_result, now2, emit_decision=False)
            session.commit()
            return self._serialize_call(session, call, reveal=True)

    # ------------------------------------------------------------------
    # Policies
    # ------------------------------------------------------------------

    def publish_policy(self, principal: Principal, yaml_text: str) -> dict[str, Any]:
        try:
            parsed = load_policy_yaml(yaml_text)
        except PolicyValidationError as exc:
            raise ApiError(
                422, "invalid_policy", "Policy validation failed", details={"reason": str(exc)}
            ) from exc

        now = utcnow()
        with self._session_factory() as session:
            current_active = session.scalar(
                select(PolicyRecord)
                .where(PolicyRecord.tenant_id == principal.tenant_id, PolicyRecord.active.is_(True))
                .order_by(PolicyRecord.version.desc())
                .limit(1)
            )
            max_version = session.scalar(
                select(func.max(PolicyRecord.version)).where(
                    PolicyRecord.tenant_id == principal.tenant_id
                )
            )
            next_version = int(max_version or 0) + 1
            if parsed.version is not None and parsed.version != next_version:
                raise ApiError(
                    422,
                    "policy_version_mismatch",
                    f"Policy version is server-assigned; expected version {next_version}",
                    details={"expected_version": next_version},
                )

            body = canonical_policy_yaml(parsed, next_version)
            policy_id = new_id("pol_", nbytes=8)
            author = f"{principal.name} ({principal.id})"
            if current_active is not None:
                session.execute(
                    update(PolicyRecord)
                    .where(PolicyRecord.id == current_active.id, PolicyRecord.active.is_(True))
                    .values(active=False)
                    .execution_options(synchronize_session=False)
                )
                session.flush()
            previous_version = int(current_active.version) if current_active is not None else None
            record = PolicyRecord(
                id=policy_id,
                tenant_id=principal.tenant_id,
                version=next_version,
                body=body,
                author=author,
                active=True,
                created_at=now,
                activated_at=now,
            )
            session.add(record)
            session.flush()
            append_event(
                session,
                tenant_id=principal.tenant_id,
                event_type="policy.published",
                payload={
                    "policy_id": policy_id,
                    "version": next_version,
                    "previous_version": previous_version,
                    "author": author,
                    "body_hash": sha256_text(body),
                    "rule_count": len(parsed.rules),
                    "rule_ids": [rule.id for rule in parsed.rules],
                },
                call_id=None,
                created_at=now,
            )
            session.commit()
            return self._serialize_policy(record, include_body=True)

    def _serialize_policy(self, record: PolicyRecord, *, include_body: bool) -> dict[str, Any]:
        data: dict[str, Any] = {
            "policy_id": record.id,
            "version": record.version,
            "author": record.author,
            "active": bool(record.active),
            "body_hash": sha256_text(record.body),
            "created_at": to_iso(ensure_utc(record.created_at)),
            "activated_at": to_iso(ensure_utc(record.activated_at)),
        }
        if include_body:
            data["body"] = record.body
        return data

    def list_policies(self, principal: Principal) -> dict[str, Any]:
        if not principal.is_operator:
            raise ApiError(403, "forbidden", "Operator credentials are required")
        with self._session_factory() as session:
            rows = list(
                session.scalars(
                    select(PolicyRecord)
                    .where(PolicyRecord.tenant_id == principal.tenant_id)
                    .order_by(PolicyRecord.version.desc())
                ).all()
            )
            return {
                "items": [self._serialize_policy(row, include_body=True) for row in rows],
                "total": len(rows),
            }

    def simulate_policy(self, principal: Principal, body: PolicySimulateRequest) -> dict[str, Any]:
        try:
            draft = load_policy_yaml(body.yaml)
        except PolicyValidationError as exc:
            raise ApiError(
                422, "invalid_policy", "Policy validation failed", details={"reason": str(exc)}
            ) from exc

        with self._session_factory() as session:
            max_version = session.scalar(
                select(func.max(PolicyRecord.version)).where(
                    PolicyRecord.tenant_id == principal.tenant_id
                )
            )
            draft_version = int(max_version or 0) + 1
            conditions = [ToolCall.tenant_id == principal.tenant_id]
            if body.since is not None:
                conditions.append(ToolCall.created_at >= ensure_utc(body.since))
            total_calls = int(
                session.scalar(select(func.count(ToolCall.id)).where(*conditions)) or 0
            )
            calls = list(
                session.scalars(
                    select(ToolCall)
                    .where(*conditions)
                    .order_by(ToolCall.created_at.asc(), ToolCall.id.asc())
                    .limit(body.max_calls + 1)
                ).all()
            )
            truncated = len(calls) > body.max_calls
            calls = calls[: body.max_calls]
            agents = {
                agent.id: agent
                for agent in session.scalars(
                    select(Agent).where(Agent.tenant_id == principal.tenant_id)
                ).all()
            }

            usage = InMemoryUsageProvider()
            changes: list[dict[str, Any]] = []
            transitions: dict[tuple[str, str], int] = {}
            counts = {
                "unchanged": 0,
                "changed": 0,
                "to_deny": 0,
                "to_require_approval": 0,
                "to_allow_or_modify": 0,
                "newly_judge_required": 0,
            }

            for call in calls:
                call_time = ensure_utc(call.created_at)
                raw_args = self._decrypt_args(call)
                agent = agents.get(call.agent_id)
                env = build_rule_env(
                    args=raw_args,
                    tool=call.tool_name,
                    agent={
                        "id": call.agent_id,
                        "name": agent.name if agent is not None else "",
                        "owner": agent.owner if agent is not None else "",
                    },
                    user_id=call.user_id,
                    request={"id": call.id, "tenant_id": call.tenant_id},
                    data_classification=call.data_classification or "internal",
                )
                env["sql"] = build_sql_env(raw_args)
                result = evaluate_policy(
                    draft,
                    tenant_id=call.tenant_id,
                    raw_args=raw_args,
                    env=env,
                    usage_provider=usage,
                    agent_id=call.agent_id,
                    now=call_time,
                    policy_version=draft_version,
                )
                old_decision = call.decision
                changed = old_decision != result.decision
                newly_judge_required = bool(result.needs_risk_judge and not call.risk)
                if result.decision != "deny" and result.usage_entries:
                    usage.record(
                        result.usage_entries,
                        tenant_id=call.tenant_id,
                        agent_id=call.agent_id,
                        created_at=call_time,
                        call_id=f"sim_{call.id}",
                    )
                if newly_judge_required:
                    counts["newly_judge_required"] += 1
                if not changed:
                    counts["unchanged"] += 1
                    continue

                counts["changed"] += 1
                if result.decision == "deny":
                    counts["to_deny"] += 1
                elif result.decision == "require_approval":
                    counts["to_require_approval"] += 1
                else:
                    counts["to_allow_or_modify"] += 1
                old_key = old_decision or "none"
                transition_key = (old_key, result.decision)
                transitions[transition_key] = transitions.get(transition_key, 0) + 1
                if old_decision in EFFECT_RANK:
                    if EFFECT_RANK[result.decision] > EFFECT_RANK[old_decision]:
                        direction = "stricter"
                    elif EFFECT_RANK[result.decision] < EFFECT_RANK[old_decision]:
                        direction = "looser"
                    else:
                        direction = "changed"
                else:
                    direction = "changed"
                changes.append(
                    {
                        "request_id": call.id,
                        "tool": call.tool_name,
                        "agent_id": call.agent_id,
                        "old_decision": old_decision,
                        "new_decision": result.decision,
                        "old_rule_id": call.rule_id,
                        "new_rule_id": result.rule_id,
                        "new_reason": result.reason,
                        "direction": direction,
                        "judge_required": bool(result.needs_risk_judge),
                        "effective_args_preview": redact_args(result.effective_args),
                    }
                )

            return {
                "draft_hash": sha256_text(body.yaml),
                "summary": {
                    "total_calls": total_calls,
                    "evaluated": len(calls),
                    "truncated": truncated,
                    **counts,
                },
                "transitions": [
                    {"from": old, "to": new, "count": count}
                    for (old, new), count in sorted(
                        transitions.items(), key=lambda item: (-item[1], item[0])
                    )
                ],
                "changes": changes,
            }

    # ------------------------------------------------------------------
    # Audit
    # ------------------------------------------------------------------

    def search_audit(
        self,
        principal: Principal,
        *,
        call_id: str | None = None,
        event_type: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
        order: str = "asc",
    ) -> dict[str, Any]:
        if order not in {"asc", "desc"}:
            raise ApiError(422, "invalid_order", "order must be 'asc' or 'desc'")
        with self._session_factory() as session:
            events = search_events(
                session,
                principal.tenant_id,
                call_id=call_id,
                event_type=event_type,
                since=since,
                until=until,
                limit=limit,
                offset=offset,
                order=order,
            )
            total = count_events(
                session,
                principal.tenant_id,
                call_id=call_id,
                event_type=event_type,
                since=since,
                until=until,
            )
            return {
                "items": [serialize_event(event) for event in events],
                "total": total,
                "limit": limit,
                "offset": offset,
                "order": order,
            }

    def export_audit_csv(
        self,
        principal: Principal,
        *,
        call_id: str | None = None,
        event_type: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 1000,
    ) -> str:
        with self._session_factory() as session:
            events = search_events(
                session,
                principal.tenant_id,
                call_id=call_id,
                event_type=event_type,
                since=since,
                until=until,
                limit=limit,
                offset=0,
                order="asc",
            )
            return events_to_csv(events)

    def verify_audit(self, principal: Principal) -> dict[str, Any]:
        with self._session_factory() as session:
            return verify_chain(session, principal.tenant_id)
