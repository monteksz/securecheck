"""SSH credential handling: validation, encryption at rest, decryption for the worker."""
from __future__ import annotations

import io
from typing import TYPE_CHECKING

from ..core.crypto import EncryptionError, encrypt_json, decrypt_json, validate_key
from ..core.errors import ApiError

if TYPE_CHECKING:  # pragma: no cover
    from ..core.config import Settings
    from ..schemas.servers import CredentialIn


class CredentialError(ValueError):
    pass


def require_encryption_key(settings: "Settings") -> str:
    try:
        validate_key(settings.encryption_key)
    except EncryptionError as exc:
        raise ApiError(503, "encryption_not_configured", str(exc)) from exc
    return settings.encryption_key


def load_private_key(private_key: str, passphrase: str | None = None):
    import paramiko

    last: Exception | None = None
    classes = [paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey]
    if hasattr(paramiko, "DSSKey"):  # removed in paramiko 4
        classes.append(paramiko.DSSKey)
    for cls in classes:
        try:
            return cls.from_private_key(io.StringIO(private_key), password=passphrase or None)
        except paramiko.PasswordRequiredException as exc:
            raise CredentialError("private key is encrypted and requires a passphrase") from exc
        except paramiko.SSHException as exc:
            last = exc
            continue
        except Exception as exc:  # malformed key material
            last = exc
            continue
    raise CredentialError(f"private key could not be parsed: {type(last).__name__ if last else 'unknown error'}")


def prepare_credential(cred: "CredentialIn", settings: "Settings") -> bytes:
    key = require_encryption_key(settings)
    if cred.kind == "ssh_password":
        payload = {"kind": "ssh_password", "password": cred.password}
    else:
        try:
            load_private_key(cred.private_key or "", cred.passphrase)
        except CredentialError as exc:
            raise ApiError(422, "invalid_private_key", str(exc)) from exc
        payload = {"kind": "ssh_private_key", "private_key": cred.private_key, "passphrase": cred.passphrase}
    return encrypt_json(payload, key)


def decrypt_credential(blob: bytes, settings: "Settings") -> dict:
    try:
        return decrypt_json(blob, settings.encryption_key)
    except EncryptionError as exc:
        raise ApiError(503, "credential_decryption_failed", str(exc)) from exc


def credential_connect_kwargs(payload: dict) -> dict:
    """Build SSHTarget.connect auth kwargs from a decrypted payload."""
    if payload.get("kind") == "ssh_password":
        return {"password": payload.get("password"), "pkey": None}
    return {"password": None, "pkey": load_private_key(payload.get("private_key") or "", payload.get("passphrase"))}
