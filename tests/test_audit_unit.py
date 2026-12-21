"""Direct unit tests for the hash-chained audit log."""

from __future__ import annotations

import csv
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from gateway.audit import append_event, compute_event_hash, events_to_csv, verify_chain
from gateway.db import (
    GENESIS_HASH,
    AuditEvent,
    AuditHead,
    Base,
    Tenant,
    create_db_engine,
    create_session_factory,
)

NOW = datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def session_factory():
    engine = create_db_engine("sqlite://")
    Base.metadata.create_all(engine)
    Session = create_session_factory(engine)
    with Session() as session:
        session.add_all([Tenant(id="ten_a", name="A"), Tenant(id="ten_b", name="B")])
        session.commit()
    yield Session
    engine.dispose()


def test_chain_links_events_and_verifies(session_factory) -> None:
    with session_factory() as session:
        first = append_event(
            session,
            tenant_id="ten_a",
            event_type="call.received",
            payload={"tool": "payments.refund", "n": 1},
            call_id="req_1",
            created_at=NOW,
        )
        second = append_event(
            session,
            tenant_id="ten_a",
            event_type="policy.decision",
            payload={"decision": "allow", "nested": {"b": 2, "a": 1}},
            call_id="req_1",
            created_at=NOW,
        )
        third = append_event(
            session,
            tenant_id="ten_a",
            event_type="call.executed",
            payload={"status": "succeeded"},
            call_id="req_1",
            created_at=NOW,
        )
        session.commit()

        assert (first.seq, second.seq, third.seq) == (1, 2, 3)
        assert first.previous_hash == GENESIS_HASH
        assert second.previous_hash == first.hash
        assert third.previous_hash == second.hash
        assert len({first.hash, second.hash, third.hash}) == 3

        head = session.get(AuditHead, "ten_a")
        assert head.last_seq == 3
        assert head.last_hash == third.hash

        result = verify_chain(session, "ten_a")
        assert result == {
            "valid": True,
            "tenant_id": "ten_a",
            "events": 3,
            "events_checked": 3,
            "head_seq": 3,
            "head_hash": third.hash,
        }


def test_chain_is_independent_per_tenant(session_factory) -> None:
    with session_factory() as session:
        a1 = append_event(session, tenant_id="ten_a", event_type="x", payload={"t": "a"}, created_at=NOW)
        b1 = append_event(session, tenant_id="ten_b", event_type="x", payload={"t": "b"}, created_at=NOW)
        a2 = append_event(session, tenant_id="ten_a", event_type="x", payload={"t": "a2"}, created_at=NOW)
        session.commit()
        assert a1.seq == 1 and b1.seq == 1 and a2.seq == 2
        assert a1.previous_hash == b1.previous_hash == GENESIS_HASH
        assert a2.previous_hash == a1.hash != b1.hash
        assert verify_chain(session, "ten_a")["valid"] is True
        assert verify_chain(session, "ten_b")["valid"] is True
        assert verify_chain(session, "ten_a")["events"] == 2
        assert verify_chain(session, "ten_b")["events"] == 1


def test_payload_tampering_is_detected(session_factory) -> None:
    with session_factory() as session:
        append_event(session, tenant_id="ten_a", event_type="call.received", payload={"n": 1}, call_id="req_1", created_at=NOW)
        append_event(session, tenant_id="ten_a", event_type="policy.decision", payload={"decision": "deny"}, call_id="req_1", created_at=NOW)
        append_event(session, tenant_id="ten_a", event_type="call.denied", payload={"n": 3}, call_id="req_1", created_at=NOW)
        session.commit()

        stored = session.scalar(select(AuditEvent).where(AuditEvent.seq == 2))
        assert stored is not None
        stored.payload = {"decision": "allow"}
        session.commit()

        result = verify_chain(session, "ten_a")
        assert result["valid"] is False
        assert result["broken_at_seq"] == 2
        assert result["events_checked"] == 1
        assert result["reason"] == "event hash does not match its content"


def test_previous_hash_tampering_is_detected(session_factory) -> None:
    with session_factory() as session:
        append_event(session, tenant_id="ten_a", event_type="x", payload={"n": 1}, created_at=NOW)
        append_event(session, tenant_id="ten_a", event_type="x", payload={"n": 2}, created_at=NOW)
        session.commit()
        stored = session.scalar(select(AuditEvent).where(AuditEvent.seq == 2))
        assert stored is not None
        stored.previous_hash = "f" * 64
        session.commit()
        result = verify_chain(session, "ten_a")
        assert result["valid"] is False
        assert result["broken_at_seq"] == 2
        assert result["reason"] == "previous_hash does not match the prior event"


def test_deleting_an_event_without_rewriting_head_is_detected(session_factory) -> None:
    with session_factory() as session:
        first = append_event(session, tenant_id="ten_a", event_type="x", payload={"n": 1}, created_at=NOW)
        last = append_event(session, tenant_id="ten_a", event_type="x", payload={"n": 2}, created_at=NOW)
        session.commit()
        session.delete(last)
        session.commit()
        result = verify_chain(session, "ten_a")
        assert result["valid"] is False
        assert result["reason"] == "audit head does not match the event chain"

        # Rewriting the database-resident head to match a shortened chain is possible for
        # someone with full DB write access; that is why production anchors the head hash
        # in a separate system. This assertion documents the boundary of the local check.
        head = session.get(AuditHead, "ten_a")
        assert head is not None
        head.last_seq = 1
        head.last_hash = first.hash
        session.commit()
        assert verify_chain(session, "ten_a")["valid"] is True


def test_head_hash_tampering_is_detected(session_factory) -> None:
    with session_factory() as session:
        append_event(session, tenant_id="ten_a", event_type="x", payload={"n": 1}, created_at=NOW)
        session.commit()
        head = session.get(AuditHead, "ten_a")
        assert head is not None
        head.last_hash = "0" * 64
        session.commit()
        result = verify_chain(session, "ten_a")
        assert result["valid"] is False
        assert result["reason"] == "audit head does not match the event chain"


def test_event_hash_is_deterministic_and_sensitive() -> None:
    kwargs = dict(
        tenant_id="ten_a",
        seq=1,
        call_id="req_1",
        event_type="x",
        payload={"b": 1, "a": 2},
        created_at=NOW,
    )
    first = compute_event_hash(GENESIS_HASH, **kwargs)
    assert first == compute_event_hash(GENESIS_HASH, **{**kwargs, "payload": {"a": 2, "b": 1}})
    assert first != compute_event_hash("f" * 64, **kwargs)
    assert first != compute_event_hash(GENESIS_HASH, **{**kwargs, "seq": 2})
    assert first != compute_event_hash(GENESIS_HASH, **{**kwargs, "payload": {"a": 2, "b": 3}})


def test_csv_export(session_factory) -> None:
    with session_factory() as session:
        append_event(
            session,
            tenant_id="ten_a",
            event_type="call.received",
            payload={"tool": "t", "args_preview": {"a": 1}},
            call_id="req_1",
            created_at=NOW,
        )
        session.commit()
        events = list(session.scalars(select(AuditEvent)).all())
        csv_text = events_to_csv(events)
        rows = list(csv.reader(csv_text.splitlines()))
        assert rows[0] == ["seq", "id", "created_at", "call_id", "type", "previous_hash", "hash", "payload"]
        assert len(rows) == 2
        assert rows[1][0] == "1"
        assert rows[1][3] == "req_1"
        assert rows[1][4] == "call.received"
        assert rows[1][5] == GENESIS_HASH
        assert rows[1][6] == events[0].hash
        assert '"args_preview"' in rows[1][7]
