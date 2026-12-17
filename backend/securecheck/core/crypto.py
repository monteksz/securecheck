"""Credential encryption at rest (Fernet / AES-128-CBC + HMAC)."""
from __future__ import annotations

import json
from typing import Any

from cryptography.fernet import Fernet, InvalidToken


class EncryptionError(RuntimeError):
    pass


KEY_VERSION = 1


def generate_key() -> str:
    return Fernet.generate_key().decode("ascii")


def validate_key(key: str) -> None:
    if not key:
        raise EncryptionError("SECURECHECK_ENCRYPTION_KEY is not set")
    try:
        Fernet(key.encode("ascii"))
    except Exception as exc:
        raise EncryptionError("SECURECHECK_ENCRYPTION_KEY is not a valid Fernet key "
                              "(generate one with: python -c 'from cryptography.fernet import Fernet; "
                              "print(Fernet.generate_key().decode())')") from exc


def encrypt_json(payload: dict[str, Any], key: str) -> bytes:
    validate_key(key)
    token = Fernet(key.encode("ascii")).encrypt(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    return b"v1:" + token


def decrypt_json(blob: bytes, key: str) -> dict[str, Any]:
    validate_key(key)
    if not blob or not blob.startswith(b"v1:"):
        raise EncryptionError("unsupported credential blob format")
    try:
        raw = Fernet(key.encode("ascii")).decrypt(blob[3:])
    except InvalidToken as exc:
        raise EncryptionError("credential could not be decrypted with the configured key") from exc
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise EncryptionError("credential payload is not an object")
    return data
