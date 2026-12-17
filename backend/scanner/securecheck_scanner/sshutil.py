"""SSH host-key probing helpers (no authentication is attempted)."""
from __future__ import annotations

import base64
import hashlib
import socket

from .targets import SSHConnectionError


def fingerprint_sha256(pkey) -> str:
    """OpenSSH-style SHA256 fingerprint of a paramiko PKey."""
    digest = hashlib.sha256(pkey.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def probe_host_key(host: str, port: int = 22, timeout: float = 8.0) -> dict[str, str]:
    """Connect, perform the SSH key exchange, return the presented host key.

    Raises SSHConnectionError on network/protocol failure.
    """
    import paramiko

    sock = None
    transport = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        transport = paramiko.Transport(sock)
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        blob = key.asbytes()
        return {
            "key_type": key.get_name(),
            "key_base64": base64.b64encode(blob).decode("ascii"),
            "fingerprint": fingerprint_sha256(key),
        }
    except (OSError, TimeoutError) as exc:
        raise SSHConnectionError(f"connection failed: {getattr(exc, 'strerror', None) or exc}") from exc
    except Exception as exc:  # paramiko.SSHException, EOFError
        raise SSHConnectionError(f"ssh handshake failed: {str(exc)[:160]}") from exc
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        elif sock is not None:
            try:
                sock.close()
            except Exception:
                pass
