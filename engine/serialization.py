"""Canonical JSON, hashing and redaction helpers shared by engine and gateway."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-*]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_FULL_EMAIL_RE = re.compile(r"^([^@\s]+)@([^@\s]+\.[^@\s]+)$")

_SENSITIVE_KEY_PARTS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "key",
        "authorization",
        "cookie",
        "cvv",
        "cvc",
        "ssn",
        "aadhaar",
        "pan",
    }
)
_SENSITIVE_COMPOUND_KEYS = frozenset(
    {"card_number", "cardnumber", "credit_card", "account_number", "bank_account", "pin"}
)
_EMAIL_KEYS = frozenset(
    {
        "email",
        "to",
        "from",
        "cc",
        "bcc",
        "recipient",
        "recipient_email",
        "contact_email",
        "customer_email",
        "sender",
        "sender_email",
        "reply_to",
    }
)
_PHONE_KEYS = frozenset({"phone", "phone_number", "mobile", "mobile_number", "msisdn", "telephone"})
_KEY_SPLIT_RE = re.compile(r"[^a-z0-9]+")

REDACTED = "[REDACTED]"


def canonical_json(value: Any) -> str:
    """Deterministic JSON used for hashing and audit-chain payloads."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def hash_json(value: Any) -> str:
    """SHA-256 of the canonical JSON encoding of a value."""
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def mask_email(value: Any) -> str:
    """Mask an email address: alice@example.com -> a***@example.com."""
    text = str(value).strip()
    match = _FULL_EMAIL_RE.match(text)
    if not match:
        return REDACTED
    local, domain = match.groups()
    return f"{local[0]}***@{domain}"


def mask_phone(value: Any) -> str:
    """Keep only the last four digits of a phone number."""
    digits = re.sub(r"\D", "", str(value))
    if len(digits) < 4:
        return REDACTED
    return f"***{digits[-4:]}"


def _key_parts(key: str) -> tuple[str, set[str]]:
    lowered = key.strip().lower()
    return lowered, {part for part in _KEY_SPLIT_RE.split(lowered) if part}


def _is_sensitive_key(key: str) -> bool:
    lowered, parts = _key_parts(key)
    if lowered in _SENSITIVE_COMPOUND_KEYS:
        return True
    return bool(parts & _SENSITIVE_KEY_PARTS)


def _is_email_key(key: str) -> bool:
    lowered, parts = _key_parts(key)
    return lowered in _EMAIL_KEYS or "email" in parts


def _is_phone_key(key: str) -> bool:
    lowered, parts = _key_parts(key)
    return lowered in _PHONE_KEYS or "phone" in parts or "mobile" in parts


def _redact_string_emails(text: str) -> str:
    return _EMAIL_RE.sub(lambda match: mask_email(match.group(0)), text)


def _redact_value(value: Any, key: str | None) -> Any:
    if key is not None:
        if _is_sensitive_key(key):
            return REDACTED
        if _is_email_key(key):
            if isinstance(value, str):
                return mask_email(value) if _EMAIL_RE.fullmatch(value.strip()) else REDACTED
            if isinstance(value, list):
                return [_redact_value(item, key) for item in value]
            return REDACTED
        if _is_phone_key(key) and isinstance(value, (str, int)):
            return mask_phone(value)

    if isinstance(value, Mapping):
        return {str(k): _redact_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value(item, None) for item in value]
    if isinstance(value, tuple):
        return [_redact_value(item, None) for item in value]
    if isinstance(value, str):
        # Free text may contain personal data even when the key is innocent.
        return _redact_string_emails(value)
    return copy.deepcopy(value)


def redact_args(value: Any) -> Any:
    """Return a deep, log-safe copy with secrets redacted and PII masked.

    Sensitive keys are replaced with ``[REDACTED]``; email values are masked;
    phone values keep only the last four digits; email addresses embedded in
    free text are masked. Everything else is preserved so approvers can still
    see business fields such as ``amount``, ``currency`` and ``sql``.
    """
    return _redact_value(value, None)
