"""Append-only, per-tenant hash-chained audit log."""

from __future__ import annotations

import csv
import io
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from engine.serialization import canonical_json, sha256_text
from engine.timeutil import ensure_utc, to_iso, utcnow
from gateway.db import GENESIS_HASH, AuditEvent, AuditHead
from gateway.security import new_id

_JSON_SCALARS = (str, int, float, bool, type(None))


def jsonable(value: Any) -> Any:
    """Recursively convert Pydantic models, datetimes and mappings to plain JSON types."""
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, datetime):
        return to_iso(value)
    if isinstance(value, Mapping):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [jsonable(item) for item in value]
    if isinstance(value, _JSON_SCALARS):
        return value
    return str(value)


def compute_event_hash(
    previous_hash: str,
    *,
    tenant_id: str,
    seq: int,
    call_id: str | None,
    event_type: str,
    payload: dict[str, Any],
    created_at: datetime,
) -> str:
    body = {
        "tenant_id": tenant_id,
        "seq": seq,
        "call_id": call_id,
        "type": event_type,
        "payload": payload,
        "created_at": to_iso(created_at),
    }
    return sha256_text(previous_hash + "\n" + canonical_json(body))


def append_event(
    session: Session,
    *,
    tenant_id: str,
    event_type: str,
    payload: dict[str, Any],
    call_id: str | None = None,
    created_at: datetime | None = None,
) -> AuditEvent:
    """Append one event inside the caller's transaction.

    The per-tenant head row is locked (Postgres ``FOR UPDATE``) and advanced in
    the same transaction as the event insert, so concurrent writers serialize
    and any rewrite breaks the chain at the next event.
    """
    clean_payload = jsonable(payload)
    event_time = ensure_utc(created_at or utcnow())

    head = session.get(AuditHead, tenant_id, with_for_update=True)
    if head is None:
        head = AuditHead(
            tenant_id=tenant_id,
            last_seq=0,
            last_hash=GENESIS_HASH,
            updated_at=event_time,
        )
        session.add(head)
        session.flush()

    seq = head.last_seq + 1
    previous_hash = head.last_hash
    event_hash = compute_event_hash(
        previous_hash,
        tenant_id=tenant_id,
        seq=seq,
        call_id=call_id,
        event_type=event_type,
        payload=clean_payload,
        created_at=event_time,
    )
    event = AuditEvent(
        id=new_id("evt_", nbytes=12),
        tenant_id=tenant_id,
        seq=seq,
        call_id=call_id,
        type=event_type,
        payload=clean_payload,
        previous_hash=previous_hash,
        hash=event_hash,
        created_at=event_time,
    )
    session.add(event)
    head.last_seq = seq
    head.last_hash = event_hash
    head.updated_at = event_time
    return event


def verify_chain(session: Session, tenant_id: str) -> dict[str, Any]:
    """Recompute the tenant's chain and compare it with the stored head."""
    events = list(
        session.scalars(
            select(AuditEvent)
            .where(AuditEvent.tenant_id == tenant_id)
            .order_by(AuditEvent.seq.asc())
        ).all()
    )
    head = session.get(AuditHead, tenant_id)
    previous_hash = GENESIS_HASH
    expected_seq = 1
    checked = 0

    for event in events:
        if event.seq != expected_seq:
            return {
                "valid": False,
                "tenant_id": tenant_id,
                "events": len(events),
                "events_checked": checked,
                "broken_at_seq": event.seq,
                "reason": f"expected seq {expected_seq}, found {event.seq}",
            }
        if event.previous_hash != previous_hash:
            return {
                "valid": False,
                "tenant_id": tenant_id,
                "events": len(events),
                "events_checked": checked,
                "broken_at_seq": event.seq,
                "reason": "previous_hash does not match the prior event",
            }
        expected_hash = compute_event_hash(
            previous_hash,
            tenant_id=tenant_id,
            seq=event.seq,
            call_id=event.call_id,
            event_type=event.type,
            payload=event.payload or {},
            created_at=ensure_utc(event.created_at),
        )
        if expected_hash != event.hash:
            return {
                "valid": False,
                "tenant_id": tenant_id,
                "events": len(events),
                "events_checked": checked,
                "broken_at_seq": event.seq,
                "reason": "event hash does not match its content",
            }
        previous_hash = event.hash
        checked += 1
        expected_seq += 1

    count = len(events)
    if head is None:
        if count == 0:
            return {
                "valid": True,
                "tenant_id": tenant_id,
                "events": 0,
                "events_checked": 0,
                "head_seq": 0,
                "head_hash": GENESIS_HASH,
            }
        return {
            "valid": False,
            "tenant_id": tenant_id,
            "events": count,
            "events_checked": checked,
            "broken_at_seq": None,
            "reason": "audit head row is missing",
        }
    if head.last_seq != count or head.last_hash != previous_hash:
        return {
            "valid": False,
            "tenant_id": tenant_id,
            "events": count,
            "events_checked": checked,
            "broken_at_seq": None,
            "reason": "audit head does not match the event chain",
        }
    return {
        "valid": True,
        "tenant_id": tenant_id,
        "events": count,
        "events_checked": checked,
        "head_seq": count,
        "head_hash": previous_hash,
    }


def serialize_event(event: AuditEvent) -> dict[str, Any]:
    return {
        "id": event.id,
        "seq": event.seq,
        "call_id": event.call_id,
        "type": event.type,
        "payload": event.payload or {},
        "previous_hash": event.previous_hash,
        "hash": event.hash,
        "created_at": to_iso(ensure_utc(event.created_at)),
    }


def _event_conditions(
    tenant_id: str,
    *,
    call_id: str | None = None,
    event_type: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> list:
    conditions = [AuditEvent.tenant_id == tenant_id]
    if call_id:
        conditions.append(AuditEvent.call_id == call_id)
    if event_type:
        conditions.append(AuditEvent.type == event_type)
    if since is not None:
        conditions.append(AuditEvent.created_at >= ensure_utc(since))
    if until is not None:
        conditions.append(AuditEvent.created_at <= ensure_utc(until))
    return conditions


def count_events(
    session: Session,
    tenant_id: str,
    *,
    call_id: str | None = None,
    event_type: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> int:
    from sqlalchemy import func

    conditions = _event_conditions(
        tenant_id, call_id=call_id, event_type=event_type, since=since, until=until
    )
    return int(session.scalar(select(func.count(AuditEvent.id)).where(*conditions)) or 0)


def search_events(
    session: Session,
    tenant_id: str,
    *,
    call_id: str | None = None,
    event_type: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 100,
    offset: int = 0,
    order: str = "asc",
) -> list[AuditEvent]:
    conditions = _event_conditions(
        tenant_id, call_id=call_id, event_type=event_type, since=since, until=until
    )
    statement = select(AuditEvent).where(*conditions)
    if order == "desc":
        statement = statement.order_by(AuditEvent.seq.desc())
    else:
        statement = statement.order_by(AuditEvent.seq.asc())
    statement = statement.limit(limit).offset(offset)
    return list(session.scalars(statement).all())


def events_to_csv(events: list[AuditEvent]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        ["seq", "id", "created_at", "call_id", "type", "previous_hash", "hash", "payload"]
    )
    for event in events:
        writer.writerow(
            [
                event.seq,
                event.id,
                to_iso(ensure_utc(event.created_at)),
                event.call_id or "",
                event.type,
                event.previous_hash,
                event.hash,
                canonical_json(event.payload or {}),
            ]
        )
    return buffer.getvalue()
