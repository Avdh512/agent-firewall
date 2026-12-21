"""Tests for canonical JSON, redaction, hashing and encryption."""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet

from engine.serialization import (
    REDACTED,
    canonical_json,
    hash_json,
    mask_email,
    mask_phone,
    redact_args,
)
from gateway.security import Encryptor, hash_token, request_fingerprint, validate_tool_args


def test_canonical_json_is_deterministic() -> None:
    assert canonical_json({"b": 1, "a": [2, {"d": 4, "c": 3}]}) == (
        '{"a":[2,{"c":3,"d":4}],"b":1}'
    )
    assert canonical_json({"z": "é", "a": 1}) == canonical_json({"a": 1, "z": "é"})


def test_hash_json_changes_when_arguments_change() -> None:
    base = hash_json({"amount": 500, "currency": "INR"})
    assert base == hash_json({"currency": "INR", "amount": 500})
    assert base != hash_json({"amount": 500.01, "currency": "INR"})


def test_canonical_json_rejects_nan() -> None:
    with pytest.raises(ValueError):
        canonical_json({"amount": float("nan")})


def test_mask_email_and_phone() -> None:
    assert mask_email("alice@example.com") == "a***@example.com"
    assert mask_email("not-an-email") == REDACTED
    assert mask_phone("+91 98765 43210") == "***3210"
    assert mask_phone("12") == REDACTED


def test_redact_args_hides_secrets_and_personal_data() -> None:
    args = {
        "amount": 500,
        "currency": "INR",
        "order_id": "ORD-1",
        "password": "hunter2",
        "api_key": "sk-live-123",
        "x-api-key": "another-secret",
        "card_number": "4111111111111111",
        "cvv": "123",
        "max_tokens": 512,
        "monkey": "banana",
        "email": "alice@example.com",
        "customer_email": "bob@example.com",
        "phone": "+1 555 010 9999",
        "note": "Contact alice@example.com about the refund",
        "sql": "DELETE FROM customers",
        "nested": {"client_secret": "shh", "emails": ["carol@example.com", "dave@example.org"]},
        "items": [{"access_token": "tok", "label": "keep"}],
    }
    redacted = redact_args(args)
    assert redacted["amount"] == 500
    assert redacted["currency"] == "INR"
    assert redacted["order_id"] == "ORD-1"
    assert redacted["sql"] == "DELETE FROM customers"
    assert redacted["password"] == REDACTED
    assert redacted["api_key"] == REDACTED
    assert redacted["x-api-key"] == REDACTED
    assert redacted["card_number"] == REDACTED
    assert redacted["cvv"] == REDACTED
    assert redacted["max_tokens"] == 512
    assert redacted["monkey"] == "banana"
    assert redacted["email"] == "a***@example.com"
    assert redacted["customer_email"] == "b***@example.com"
    assert redacted["phone"] == "***9999"
    assert redacted["note"] == "Contact a***@example.com about the refund"
    assert redacted["nested"]["client_secret"] == REDACTED
    assert redacted["nested"]["emails"] == ["c***@example.com", "d***@example.org"]
    assert redacted["items"] == [{"access_token": REDACTED, "label": "keep"}]
    # Original input is untouched.
    assert args["password"] == "hunter2"
    assert args["email"] == "alice@example.com"


def test_redact_args_non_email_under_email_key_is_redacted() -> None:
    redacted = redact_args({"customer_email": "definitely not an email"})
    assert redacted["customer_email"] == REDACTED


def test_redact_args_preserves_non_sensitive_lists() -> None:
    assert redact_args({"tags": ["a", "b"], "flag": True, "count": 3}) == {
        "tags": ["a", "b"],
        "flag": True,
        "count": 3,
    }


def test_encryptor_roundtrip_and_wrong_key() -> None:
    key = Fernet.generate_key().decode("ascii")
    other_key = Fernet.generate_key().decode("ascii")
    encryptor = Encryptor(key)
    ciphertext = encryptor.encrypt_json({"amount": 500, "currency": "INR"})
    assert "500" not in ciphertext
    assert encryptor.decrypt_json(ciphertext) == {"amount": 500, "currency": "INR"}
    with pytest.raises(ValueError):
        Encryptor(other_key).decrypt_json(ciphertext)


def test_encryptor_requires_valid_key() -> None:
    with pytest.raises(ValueError):
        Encryptor("not-a-fernet-key")
    with pytest.raises(ValueError):
        Encryptor(None, production=True)


def test_encryptor_dev_fallback_is_deterministic() -> None:
    first = Encryptor(None)
    second = Encryptor(None)
    token = first.encrypt_json({"a": 1})
    assert second.decrypt_json(token) == {"a": 1}


def test_token_hash_and_fingerprint() -> None:
    assert hash_token("abc") == hash_token("abc")
    assert hash_token("abc") != hash_token("abd")
    assert request_fingerprint("t", {"a": 1}, "u") != request_fingerprint("t", {"a": 1}, "v")


def test_validate_tool_args() -> None:
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["amount", "currency"],
        "properties": {
            "amount": {"type": "number", "exclusiveMinimum": 0},
            "currency": {"type": "string", "enum": ["INR", "USD"]},
            "email": {"type": "string", "format": "email"},
        },
    }
    assert validate_tool_args(schema, {"amount": 500, "currency": "INR"}) == []
    errors = validate_tool_args(schema, {"amount": -1, "currency": "GBP", "extra": 1})
    assert len(errors) == 3
    assert any("amount" in error for error in errors)
    assert any("currency" in error for error in errors)
    assert any("extra" in error for error in errors)
    email_errors = validate_tool_args(schema, {"amount": 1, "currency": "INR", "email": "nope"})
    assert email_errors and "email" in email_errors[0]
