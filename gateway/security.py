"""Tokens, encryption, argument validation and request fingerprints."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from jsonschema import FormatChecker
from jsonschema.validators import Draft202012Validator, validator_for

from engine.serialization import canonical_json, hash_json

AGENT_TOKEN_PREFIX = "af_agent_"
OPERATOR_TOKEN_PREFIX = "af_op_"
_DEV_KEY_SEED = b"agent-firewall-development-only-key-v1"


def resolve_encryption_key(configured: str | None, *, production: bool = False) -> str:
    """Use the configured Fernet key or a clearly development-only fallback."""
    if configured:
        try:
            Fernet(configured.encode("ascii"))
        except Exception as exc:
            raise ValueError(
                "AGENT_FIREWALL_ENCRYPTION_KEY must be a valid Fernet key "
                "(generate one with Fernet.generate_key())"
            ) from exc
        return configured
    if production:
        raise ValueError("AGENT_FIREWALL_ENCRYPTION_KEY is required in production")
    digest = hashlib.sha256(_DEV_KEY_SEED).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii")


class Encryptor:
    """JSON-at-rest encryption for argument and result payloads."""

    def __init__(self, key: str | None = None, *, production: bool = False) -> None:
        self._fernet = Fernet(resolve_encryption_key(key, production=production).encode("ascii"))

    def encrypt_json(self, value: Any) -> str:
        raw = canonical_json(value).encode("utf-8")
        return self._fernet.encrypt(raw).decode("ascii")

    def decrypt_json(self, token: str) -> Any:
        try:
            raw = self._fernet.decrypt(token.encode("ascii"))
        except InvalidToken as exc:
            raise ValueError(
                "Stored ciphertext could not be decrypted; check AGENT_FIREWALL_ENCRYPTION_KEY"
            ) from exc
        return json.loads(raw.decode("utf-8"))


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_token(prefix: str) -> str:
    if prefix == "agent":
        prefix = AGENT_TOKEN_PREFIX
    elif prefix == "operator":
        prefix = OPERATOR_TOKEN_PREFIX
    if not prefix.endswith("_"):
        prefix += "_"
    return prefix + secrets.token_urlsafe(32)


def new_id(prefix: str, nbytes: int = 8) -> str:
    """Generate an opaque prefixed identifier, e.g. ``req_1a2b3c4d5e6f7a8b``."""
    return f"{prefix}{secrets.token_hex(nbytes)}"


def approval_id_for(request_id: str) -> str:
    """Deterministic approval id derived from the request id (one approval row per call)."""
    suffix = request_id.split("_", 1)[1] if "_" in request_id else request_id
    return f"apr_{suffix}"


def validate_tool_args(schema: dict[str, Any], args: dict[str, Any]) -> list[str]:
    """Validate tool arguments against JSON Schema. Returns human-readable errors."""
    try:
        validator_cls = validator_for(schema, default=Draft202012Validator)
        validator_cls.check_schema(schema)
        validator = validator_cls(schema, format_checker=FormatChecker())
    except Exception as exc:
        return [f"Tool schema is invalid: {type(exc).__name__}"]
    errors: list[str] = []
    for error in sorted(validator.iter_errors(args), key=lambda item: list(item.absolute_path)):
        path = ".".join(str(part) for part in error.absolute_path) or "args"
        message = str(error.message)
        if len(message) > 240:
            message = message[:237] + "..."
        errors.append(f"{path}: {message}")
        if len(errors) >= 10:
            break
    return errors


def request_fingerprint(tool: str, args: dict[str, Any], user_id: str | None) -> str:
    return hash_json({"tool": tool, "args": args, "user_id": user_id})
