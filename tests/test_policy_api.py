"""Policy publishing, simulation, audit search/export, and tenant isolation tests."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from sqlalchemy import select, update

from engine.serialization import sha256_text
from gateway.db import Agent, AuditEvent, Operator, Tenant
from gateway.security import generate_token, hash_token
from tests.helpers import (
    budget_policy,
    event_types,
    op_headers,
    refund_args,
    submit_call,
)

ROOT = Path(__file__).resolve().parents[1]


def _publish(client, tokens, yaml_text: str):
    return client.post(
        "/v1/policies",
        headers=op_headers(tokens, "operator_security"),
        json={"yaml": yaml_text},
    )


def _simulate(client, tokens, yaml_text: str, **params):
    return client.post(
        "/v1/policies/simulate",
        headers=op_headers(tokens, "operator_security"),
        json={"yaml": yaml_text, **params},
    )


ALLOW_ALL_REFUNDS_DRAFT = """
default: deny
rules:
  - id: allow-all-refunds
    description: "Allow every refund"
    tool: payments.refund
    when: 'true'
    effect: allow
"""


def stricter_draft(policy_yaml: str, *, version: int | None = None) -> str:
    draft = policy_yaml.replace("args.amount <= 2000", "args.amount <= 200").replace(
        "args.amount > 2000", "args.amount > 200"
    )
    if version is not None:
        draft = draft.replace("version: 1", f"version: {version}")
    else:
        draft = draft.replace("version: 1\n", "")
    return draft


# ---------------------------------------------------------------------------
# Publishing and versioning
# ---------------------------------------------------------------------------


def test_policy_publish_versioning_and_immediate_effect(api, policy_yaml: str) -> None:
    security = op_headers(api.tokens, "operator_security")
    admin = op_headers(api.tokens, "operator_admin")

    initial = api.client.get("/v1/policies", headers=security)
    assert initial.status_code == 200
    assert initial.json()["total"] == 1
    item = initial.json()["items"][0]
    assert item["version"] == 1
    assert item["active"] is True
    assert item["policy_id"] == "pol_demo_v1"
    assert item["body"].startswith("version: 1\n")
    assert item["body_hash"] == sha256_text(item["body"])

    # The version is server-assigned: a stale or jumping version is rejected.
    mismatch = _publish(api.client, api.tokens, policy_yaml.replace("version: 1", "version: 5"))
    assert mismatch.status_code == 422
    assert mismatch.json()["error"]["code"] == "policy_version_mismatch"
    assert mismatch.json()["error"]["details"]["expected_version"] == 2
    assert api.client.get("/v1/policies", headers=security).json()["total"] == 1

    # Invalid policies never become active.
    duplicate_key = "version: 2\ndefault: deny\ndefault: allow\nrules: []\n"
    invalid = _publish(api.client, api.tokens, duplicate_key)
    assert invalid.status_code == 422
    assert invalid.json()["error"]["code"] == "invalid_policy"
    assert "duplicate key" in invalid.json()["error"]["details"]["reason"]

    missing_approvers = "version: 2\ndefault: deny\nrules:\n  - id: r1\n    tool: t\n    effect: require_approval\n"
    invalid = _publish(api.client, api.tokens, missing_approvers)
    assert invalid.status_code == 422
    assert invalid.json()["error"]["code"] == "invalid_policy"

    # Publish v2 that lowers the refund threshold from 2000 to 200.
    v2_yaml = stricter_draft(policy_yaml, version=2)
    published = _publish(api.client, api.tokens, v2_yaml)
    assert published.status_code == 201, published.text
    v2 = published.json()
    assert v2["version"] == 2
    assert v2["active"] is True
    assert v2["author"] == "Security Engineer (op_security)"
    assert v2["body"].startswith("version: 2\n")
    assert v2["body_hash"] == sha256_text(v2["body"])
    assert v2["created_at"] and v2["activated_at"]

    listing = api.client.get("/v1/policies", headers=security).json()
    assert listing["total"] == 2
    assert [(entry["version"], entry["active"]) for entry in listing["items"]] == [
        (2, True),
        (1, False),
    ]

    # 150 INR is allowed under v2; 500 INR is now held.
    allowed = submit_call(api.client, api.tokens, args=refund_args(150, order_id="ORD-150"))
    assert allowed.status_code == 200
    assert allowed.json()["status"] == "succeeded"
    assert allowed.json()["policy_version"] == 2

    held = submit_call(api.client, api.tokens, args=refund_args(500, order_id="ORD-500"))
    assert held.status_code == 200
    held_data = held.json()
    assert held_data["status"] == "pending_approval"
    assert held_data["decision"] == "require_approval"
    assert held_data["rule_id"] == "large-refunds"
    assert held_data["policy_version"] == 2
    assert held_data["approvers"] == ["finance_lead"]
    assert [r["rule_id"] for r in held_data["matched_rules"]] == ["refund-guardrails", "large-refunds"]

    # Audit includes the policy publication and the decisions made under v2.
    events = api.client.get(
        "/v1/audit",
        headers=op_headers(api.tokens, "operator_auditor"),
        params={"type": "policy.published"},
    ).json()
    assert events["total"] == 2
    first_pub, second_pub = events["items"]
    assert first_pub["payload"]["version"] == 1
    assert second_pub["payload"]["version"] == 2
    assert second_pub["payload"]["previous_version"] == 1
    assert second_pub["payload"]["author"] == "Security Engineer (op_security)"
    assert second_pub["payload"]["body_hash"] == v2["body_hash"]
    assert second_pub["payload"]["rule_count"] == len(load_rule_ids(v2_yaml))

    held_events = api.client.get(
        "/v1/audit",
        headers=op_headers(api.tokens, "operator_auditor"),
        params={"call_id": held_data["request_id"]},
    ).json()["items"]
    assert held_events[1]["payload"]["policy_version"] == 2

    # Admin can publish too. v3 removes all rules, so refunds are denied.
    v3_yaml = "version: 3\ndefault: deny\nrules: []\n"
    published_v3 = api.client.post("/v1/policies", headers=admin, json={"yaml": v3_yaml})
    assert published_v3.status_code == 201, published_v3.text
    assert published_v3.json()["version"] == 3
    assert published_v3.json()["active"] is True
    denied = submit_call(api.client, api.tokens, args=refund_args(100, order_id="ORD-100"))
    assert denied.status_code == 200
    assert denied.json()["status"] == "denied"
    assert denied.json()["policy_version"] == 3
    assert denied.json()["reason"] == "No policy rule matched; default deny"
    assert "rule_id" not in denied.json()

    assert api.client.get(
        "/v1/audit/verify", headers=op_headers(api.tokens, "operator_auditor")
    ).json()["valid"] is True


def load_rule_ids(yaml_text: str) -> list[str]:
    from engine.policies import load_policy_yaml

    return [rule.id for rule in load_policy_yaml(yaml_text).rules]


# ---------------------------------------------------------------------------
# Simulation
# ---------------------------------------------------------------------------


def _seed_three_calls(api) -> tuple[str, str, str]:
    small_a = submit_call(api.client, api.tokens, args=refund_args(500, order_id="ORD-A")).json()
    small_b = submit_call(api.client, api.tokens, args=refund_args(1500, order_id="ORD-B")).json()
    large = submit_call(api.client, api.tokens, args=refund_args(25000, order_id="ORD-C")).json()
    assert small_a["status"] == "succeeded"
    assert small_b["status"] == "succeeded"
    assert large["status"] == "pending_approval"
    return small_a["request_id"], small_b["request_id"], large["request_id"]


def test_simulation_previews_flips_without_side_effects(api, policy_yaml: str) -> None:
    request_a, request_b, request_c = _seed_three_calls(api)
    before_policies = api.client.get(
        "/v1/policies", headers=op_headers(api.tokens, "operator_security")
    ).json()
    before_calls = api.client.get(
        "/v1/tool-calls", headers=op_headers(api.tokens, "operator_auditor")
    ).json()
    before_audit_count = api.client.get(
        "/v1/audit", headers=op_headers(api.tokens, "operator_auditor")
    ).json()["total"]

    # Stricter draft: threshold drops from 2000 to 200 -> two allowed calls flip to held.
    stricter = _simulate(api.client, api.tokens, stricter_draft(policy_yaml, version=2))
    assert stricter.status_code == 200, stricter.text
    body = stricter.json()
    assert body["summary"] == {
        "total_calls": 3,
        "evaluated": 3,
        "truncated": False,
        "unchanged": 1,
        "changed": 2,
        "to_deny": 0,
        "to_require_approval": 2,
        "to_allow_or_modify": 0,
        "newly_judge_required": 0,
    }
    assert body["transitions"] == [{"from": "allow", "to": "require_approval", "count": 2}]
    changes = body["changes"]
    assert [change["request_id"] for change in changes] == [request_a, request_b]
    for change in changes:
        assert change["tool"] == "payments.refund"
        assert change["old_decision"] == "allow"
        assert change["new_decision"] == "require_approval"
        assert change["old_rule_id"] == "refund-guardrails"
        assert change["new_rule_id"] == "large-refunds"
        assert change["direction"] == "stricter"
        assert change["judge_required"] is False
        assert change["new_reason"]
        assert change["effective_args_preview"]["currency"] == "INR"
    assert body["draft_hash"] == sha256_text(stricter_draft(policy_yaml, version=2))

    # Looser draft: allow all refunds -> only the large held call changes.
    looser = _simulate(api.client, api.tokens, ALLOW_ALL_REFUNDS_DRAFT)
    assert looser.status_code == 200
    body = looser.json()
    assert body["summary"] == {
        "total_calls": 3,
        "evaluated": 3,
        "truncated": False,
        "unchanged": 2,
        "changed": 1,
        "to_deny": 0,
        "to_require_approval": 0,
        "to_allow_or_modify": 1,
        "newly_judge_required": 0,
    }
    assert body["transitions"] == [{"from": "require_approval", "to": "allow", "count": 1}]
    change = body["changes"][0]
    assert change["request_id"] == request_c
    assert change["direction"] == "looser"
    assert change["old_decision"] == "require_approval"
    assert change["new_decision"] == "allow"
    assert change["new_rule_id"] == "allow-all-refunds"
    assert change["effective_args_preview"]["amount"] == 25000

    # Deny-all-refunds draft: all three calls would be denied.
    freeze = """
default: deny
rules:
  - id: refund-freeze
    description: "Refunds frozen"
    tool: payments.refund
    when: 'true'
    effect: deny
"""
    frozen = _simulate(api.client, api.tokens, freeze).json()
    assert frozen["summary"]["changed"] == 3
    assert frozen["summary"]["to_deny"] == 3
    assert {change["new_decision"] for change in frozen["changes"]} == {"deny"}
    assert {change["direction"] for change in frozen["changes"]} == {"stricter"}
    assert frozen["summary"]["unchanged"] == 0

    # Adding the risk judge marks the two small calls as needing judgment, without changing decisions.
    judge_draft = """
default: deny
risk_judge:
  enabled: true
  approval_threshold: 0.6
  deny_threshold: 0.9
  approvers: [security_engineer]
  expires_in: 4h
rules:
  - id: judge-small-refunds
    tool: payments.refund
    when: args.amount <= 2000 and args.currency == 'INR'
    effect: allow
    risk_judge: true
  - id: allow-inr-refunds
    tool: payments.refund
    when: args.currency == 'INR'
    effect: allow
  - id: hold-large-refunds
    tool: payments.refund
    when: args.amount > 2000 and args.currency == 'INR'
    effect: require_approval
    approvers: [finance_lead]
    expires_in: 4h
"""
    judged = _simulate(api.client, api.tokens, judge_draft).json()
    assert judged["summary"]["changed"] == 0
    assert judged["summary"]["unchanged"] == 3
    assert judged["summary"]["newly_judge_required"] == 2
    assert judged["changes"] == []

    # Truncation limit is honored and reported.
    truncated = _simulate(api.client, api.tokens, ALLOW_ALL_REFUNDS_DRAFT, max_calls=2).json()
    assert truncated["summary"]["total_calls"] == 3
    assert truncated["summary"]["evaluated"] == 2
    assert truncated["summary"]["truncated"] is True
    assert truncated["summary"]["changed"] == 0
    assert truncated["changes"] == []

    # `since` filters the replayed history.
    none_recent = _simulate(
        api.client, api.tokens, ALLOW_ALL_REFUNDS_DRAFT, since="2999-01-01T00:00:00Z"
    ).json()
    assert none_recent["summary"]["total_calls"] == 0
    assert none_recent["summary"]["evaluated"] == 0
    assert none_recent["changes"] == []

    # Simulation is read-only: no policies, calls, or audit events were created.
    after_policies = api.client.get(
        "/v1/policies", headers=op_headers(api.tokens, "operator_security")
    ).json()
    after_calls = api.client.get(
        "/v1/tool-calls", headers=op_headers(api.tokens, "operator_auditor")
    ).json()
    after_audit_count = api.client.get(
        "/v1/audit", headers=op_headers(api.tokens, "operator_auditor")
    ).json()["total"]
    assert after_policies == before_policies
    assert after_calls == before_calls
    assert after_audit_count == before_audit_count
    assert api.client.get(
        "/v1/audit/verify", headers=op_headers(api.tokens, "operator_auditor")
    ).json()["valid"] is True


def test_simulation_invalid_draft_is_rejected(api) -> None:
    response = _simulate(api.client, api.tokens, "default: allow\nrules: []\n")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_policy"
    response = _simulate(api.client, api.tokens, "rules:\n  - id: r1\n")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_policy"
    response = api.client.post(
        "/v1/policies/simulate",
        headers=op_headers(api.tokens, "operator_security"),
        json={"yaml": ALLOW_ALL_REFUNDS_DRAFT, "max_calls": 0},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"


def test_simulation_accumulates_budget_and_rate_usage(api) -> None:
    requests = []
    for index in range(3):
        response = submit_call(
            api.client, api.tokens, args=refund_args(500, order_id=f"ORD-SIM-{index}")
        ).json()
        assert response["status"] == "succeeded"
        requests.append(response["request_id"])

    budget_draft = budget_policy(budget_max=1000, rate_max=100)
    result = _simulate(api.client, api.tokens, budget_draft).json()
    assert result["summary"]["total_calls"] == 3
    assert result["summary"]["unchanged"] == 2
    assert result["summary"]["changed"] == 1
    assert result["summary"]["to_require_approval"] == 1
    assert len(result["changes"]) == 1
    change = result["changes"][0]
    assert change["request_id"] == requests[2]
    assert change["new_rule_id"] == "refund-limits"
    assert change["new_reason"].startswith("Budget exceeded for rule 'refund-limits'")
    assert change["direction"] == "stricter"

    rate_draft = budget_policy(budget_max=50_000, rate_max=2)
    result = _simulate(api.client, api.tokens, rate_draft).json()
    assert result["summary"]["unchanged"] == 2
    assert result["summary"]["changed"] == 1
    assert result["changes"][0]["request_id"] == requests[2]
    assert result["changes"][0]["new_reason"].startswith("Rate limit exceeded for rule 'refund-limits'")


# ---------------------------------------------------------------------------
# Audit search, export, and tamper detection
# ---------------------------------------------------------------------------


def test_audit_search_pagination_csv_and_verify(api) -> None:
    auditor = op_headers(api.tokens, "operator_auditor")
    small = submit_call(api.client, api.tokens, args=refund_args(500, order_id="ORD-A")).json()
    denied = submit_call(
        api.client, api.tokens, tool="db.execute", args={"sql": "DELETE FROM customers"}
    ).json()
    held = submit_call(api.client, api.tokens, args=refund_args(25000, order_id="ORD-C")).json()
    rejected = api.client.post(
        f"/v1/approvals/{held['approval_id']}",
        headers=op_headers(api.tokens, "operator_finance"),
        json={"verdict": "reject", "comment": "not eligible"},
    )
    assert rejected.status_code == 200

    everything = api.client.get("/v1/audit", headers=auditor, params={"limit": 100})
    assert everything.status_code == 200
    data = everything.json()
    assert data["order"] == "asc"
    assert data["limit"] == 100 and data["offset"] == 0
    assert data["total"] == 12  # policy.published + 3 + 3 + 3 + 2 (held has 5 events, including 2 before reject)
    items = data["items"]
    assert [event["seq"] for event in items] == list(range(1, 13))
    assert items[0]["type"] == "policy.published"
    assert items[0]["call_id"] is None
    assert items[0]["previous_hash"] == "0" * 64
    for previous, current in zip(items, items[1:], strict=False):
        assert current["previous_hash"] == previous["hash"]
    assert all(len(event["hash"]) == 64 for event in items)

    by_call = api.client.get("/v1/audit", headers=auditor, params={"call_id": small["request_id"]}).json()
    assert by_call["total"] == 3
    assert event_types(by_call["items"]) == ["call.received", "policy.decision", "call.executed"]

    for request_id, expected_types in (
        (denied["request_id"], ["call.received", "policy.decision", "call.denied"]),
        (
            held["request_id"],
            [
                "call.received",
                "policy.decision",
                "approval.requested",
                "approval.rejected",
                "call.denied",
            ],
        ),
    ):
        result = api.client.get("/v1/audit", headers=auditor, params={"call_id": request_id}).json()
        assert result["total"] == len(expected_types)
        assert event_types(result["items"]) == expected_types

    for event_type, expected_total in (
        ("call.received", 3),
        ("policy.decision", 3),
        ("approval.requested", 1),
        ("approval.rejected", 1),
        ("approval.approved", 0),
        ("call.executed", 1),
        ("call.denied", 2),
        ("unknown.type", 0),
    ):
        result = api.client.get("/v1/audit", headers=auditor, params={"type": event_type}).json()
        assert result["total"] == expected_total, event_type

    # Ordering and pagination.
    desc = api.client.get("/v1/audit", headers=auditor, params={"order": "desc", "limit": 3}).json()
    assert desc["order"] == "desc"
    assert [event["seq"] for event in desc["items"]] == [12, 11, 10]
    assert desc["total"] == 12
    page = api.client.get("/v1/audit", headers=auditor, params={"limit": 5, "offset": 5}).json()
    assert [event["seq"] for event in page["items"]] == [6, 7, 8, 9, 10]
    assert page["total"] == 12
    offset_desc = api.client.get(
        "/v1/audit", headers=auditor, params={"order": "desc", "limit": 3, "offset": 1}
    ).json()
    assert [event["seq"] for event in offset_desc["items"]] == [11, 10, 9]

    # Time filters.
    future = api.client.get("/v1/audit", headers=auditor, params={"since": "2999-01-01T00:00:00Z"}).json()
    assert future["total"] == 0 and future["items"] == []
    past = api.client.get("/v1/audit", headers=auditor, params={"until": "2000-01-01T00:00:00Z"}).json()
    assert past["total"] == 0
    all_time = api.client.get("/v1/audit", headers=auditor, params={"since": "2000-01-01T00:00:00Z"}).json()
    assert all_time["total"] == 12

    # Parameter validation.
    assert api.client.get("/v1/audit", headers=auditor, params={"order": "sideways"}).status_code == 422
    assert api.client.get("/v1/audit", headers=auditor, params={"export": "xml"}).status_code == 422
    assert api.client.get("/v1/audit", headers=auditor, params={"limit": 0}).status_code == 422
    assert api.client.get("/v1/audit", headers=auditor, params={"limit": 5000}).status_code == 422

    # CSV export.
    exported = api.client.get("/v1/audit", headers=auditor, params={"export": "csv", "limit": 1000})
    assert exported.status_code == 200
    assert exported.headers["content-type"].startswith("text/csv")
    assert "attachment" in exported.headers["content-disposition"]
    rows = list(csv.reader(io.StringIO(exported.text)))
    assert rows[0] == ["seq", "id", "created_at", "call_id", "type", "previous_hash", "hash", "payload"]
    assert len(rows) == 13
    assert [row[0] for row in rows[1:]] == [str(i) for i in range(1, 13)]
    assert rows[1][4] == "policy.published"
    payload = json.loads(rows[2][7])
    assert payload["tool"] == "payments.refund"

    filtered_csv = api.client.get(
        "/v1/audit",
        headers=auditor,
        params={"export": "csv", "call_id": small["request_id"]},
    )
    filtered_rows = list(csv.reader(io.StringIO(filtered_csv.text)))
    assert len(filtered_rows) == 4
    assert [row[4] for row in filtered_rows[1:]] == ["call.received", "policy.decision", "call.executed"]

    # Chain verification.
    verify = api.client.get("/v1/audit/verify", headers=auditor)
    assert verify.status_code == 200
    result = verify.json()
    assert result["valid"] is True
    assert result["tenant_id"] == "ten_demo"
    assert result["events"] == 12
    assert result["events_checked"] == 12
    assert result["head_seq"] == 12
    assert result["head_hash"] == items[-1]["hash"]
    assert result["broken_at_seq"] is None
    assert result["reason"] is None

    # Tampering with a stored payload breaks verification at that event.
    with api.session_factory() as session:
        event = session.scalar(select(AuditEvent).where(AuditEvent.seq == 5))
        assert event is not None
        session.execute(
            update(AuditEvent)
            .where(AuditEvent.id == event.id)
            .values(payload={**event.payload, "decision": "allow"})
        )
        session.commit()
    broken = api.client.get("/v1/audit/verify", headers=auditor).json()
    assert broken["valid"] is False
    assert broken["broken_at_seq"] == 5
    assert broken["events_checked"] == 4
    assert broken["reason"] == "event hash does not match its content"


# ---------------------------------------------------------------------------
# Tenant isolation
# ---------------------------------------------------------------------------


def test_tenant_isolation_across_calls_approvals_policies_and_audit(api, policy_yaml: str) -> None:
    first_call = submit_call(api.client, api.tokens, args=refund_args(500, order_id="ORD-T1")).json()
    first_pending = submit_call(
        api.client, api.tokens, args=refund_args(25000, order_id="ORD-T2")
    ).json()
    assert first_call["status"] == "succeeded"
    assert first_pending["status"] == "pending_approval"
    first_request = first_call["request_id"]
    first_approval = first_pending["approval_id"]
    first_events_total = api.client.get(
        "/v1/audit", headers=op_headers(api.tokens, "operator_auditor")
    ).json()["total"]

    other_tokens: dict[str, str] = {}
    with api.session_factory() as session:
        session.add(Tenant(id="ten_other", name="Other Tenant"))
        session.flush()
        for operator_id, name, role, token_key in (
            ("op_other_aud", "Other Auditor", "auditor", "auditor"),
            ("op_other_fin", "Other Finance", "finance_lead", "finance"),
            ("op_other_sec", "Other Security", "security_engineer", "security"),
            ("op_other_admin", "Other Admin", "admin", "admin"),
        ):
            token = generate_token("operator")
            other_tokens[token_key] = token
            session.add(
                Operator(
                    id=operator_id,
                    tenant_id="ten_other",
                    name=name,
                    email=f"{token_key}@other.local",
                    role=role,
                    token_hash=hash_token(token),
                    status="active",
                )
            )
        agent_token = generate_token("agent")
        other_tokens["agent"] = agent_token
        session.add(
            Agent(
                id="agt_other",
                tenant_id="ten_other",
                name="Other Agent",
                owner="Other",
                credential_hash=hash_token(agent_token),
                status="active",
            )
        )
        session.commit()

    other_auditor = op_headers(other_tokens, "auditor")
    other_finance = op_headers(other_tokens, "finance")
    other_security = op_headers(other_tokens, "security")

    # Audit is empty and verifies independently for the other tenant.
    other_audit = api.client.get("/v1/audit", headers=other_auditor)
    assert other_audit.status_code == 200
    assert other_audit.json()["total"] == 0
    assert other_audit.json()["items"] == []
    other_verify = api.client.get("/v1/audit/verify", headers=other_auditor).json()
    assert other_verify["valid"] is True
    assert other_verify["tenant_id"] == "ten_other"
    assert other_verify["events"] == 0
    assert other_verify["head_seq"] == 0
    assert other_verify["head_hash"] == "0" * 64

    # No calls, approvals, tools, or policies leak across the tenant boundary.
    assert api.client.get("/v1/tool-calls", headers=other_auditor).json()["total"] == 0
    assert api.client.get("/v1/tool-calls", headers=other_finance).json()["items"] == []
    for request_id in (first_request, first_pending["request_id"]):
        assert api.client.get(f"/v1/tool-calls/{request_id}", headers=other_auditor).status_code == 404
        assert api.client.get(f"/v1/tool-calls/{request_id}", headers=other_finance).status_code == 404
    assert api.client.get("/v1/approvals", headers=other_finance).json()["total"] == 0
    assert api.client.get(f"/v1/approvals/{first_approval}", headers=other_auditor).status_code == 404
    decide_other = api.client.post(
        f"/v1/approvals/{first_approval}",
        headers=other_finance,
        json={"verdict": "approve"},
    )
    assert decide_other.status_code == 404
    assert decide_other.json()["error"]["code"] == "approval_not_found"
    assert api.client.get("/v1/policies", headers=other_auditor).json()["items"] == []
    assert api.client.get("/v1/policies", headers=other_finance).json()["total"] == 0
    simulation = api.client.post(
        "/v1/policies/simulate",
        headers=other_security,
        json={"yaml": ALLOW_ALL_REFUNDS_DRAFT},
    )
    assert simulation.status_code == 200
    assert simulation.json()["summary"]["total_calls"] == 0
    assert simulation.json()["summary"]["evaluated"] == 0
    assert simulation.json()["changes"] == []

    # Tools are tenant-scoped: the other agent has no registered tools.
    no_tool = submit_call(
        api.client, other_tokens, agent_key="agent", args=refund_args(500, order_id="ORD-X")
    )
    assert no_tool.status_code == 404
    assert no_tool.json()["error"]["code"] == "tool_not_found"

    # Publishing in the other tenant starts its own version sequence at 1.
    other_publish = api.client.post(
        "/v1/policies", headers=other_security, json={"yaml": ALLOW_ALL_REFUNDS_DRAFT}
    )
    assert other_publish.status_code == 201
    assert other_publish.json()["version"] == 1
    other_after = api.client.get("/v1/audit", headers=other_auditor).json()
    assert other_after["total"] == 1
    assert other_after["items"][0]["type"] == "policy.published"
    assert other_after["items"][0]["payload"]["version"] == 1
    assert api.client.get("/v1/audit/verify", headers=other_auditor).json()["valid"] is True

    # The first tenant is untouched and its approval can still be decided.
    first_policies = api.client.get(
        "/v1/policies", headers=op_headers(api.tokens, "operator_security")
    ).json()
    assert first_policies["total"] == 1
    assert first_policies["items"][0]["version"] == 1
    first_audit_after = api.client.get(
        "/v1/audit", headers=op_headers(api.tokens, "operator_auditor")
    ).json()
    assert first_audit_after["total"] == first_events_total
    approve_first = api.client.post(
        f"/v1/approvals/{first_approval}",
        headers=op_headers(api.tokens, "operator_finance"),
        json={"verdict": "approve"},
    )
    assert approve_first.status_code == 200
    assert approve_first.json()["status"] == "succeeded"
    assert approve_first.json()["result"]["order_id"] == "ORD-T2"
    assert api.client.get(
        "/v1/audit/verify", headers=op_headers(api.tokens, "operator_auditor")
    ).json()["valid"] is True
