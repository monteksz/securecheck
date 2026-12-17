"""Targets: the read-only inspection surface used by collectors.

LocalTarget   - inspects the host (or the container) the worker runs in.
HostFsTarget  - LocalTarget in "host-filesystem" mode: files under a read-only
                mount (e.g. /host), commands unavailable.
SSHTarget     - inspects a remote host through SSH with a pinned host key and
                the same read-only command allowlist.
"""
from __future__ import annotations

import base64
import os
import shlex
import socket
import stat as stat_mod
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Sequence

from .models import TargetDescription
from .readonly import assert_allowed

MAX_FILE_BYTES = 512 * 1024
MAX_OUTPUT_BYTES = 256 * 1024
MAX_DIR_ENTRIES = 4096
DEFAULT_CMD_TIMEOUT = 15.0
DEFAULT_CONNECT_TIMEOUT = 10.0


class TargetError(RuntimeError):
    """Generic target failure (I/O, permission, protocol)."""


@dataclass
class CommandResult:
    argv: list[str]
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    ok: bool = False
    timed_out: bool = False
    truncated: bool = False
    error: str | None = None
    duration_ms: float = 0.0


@dataclass
class FileRead:
    path: str
    content: str | None = None
    bytes_read: int = 0
    truncated: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.content is not None and self.error is None


@dataclass
class StatInfo:
    path: str
    exists: bool = False
    mode: int = 0
    uid: int = 0
    gid: int = 0
    size: int = 0
    is_file: bool = False
    is_dir: bool = False
    is_symlink: bool = False
    error: str | None = None

    @property
    def mode_octal(self) -> str:
        return f"{stat_mod.S_IMODE(self.mode):04o}"


@dataclass
class DirEntry:
    name: str
    mode: int = 0
    uid: int = 0
    gid: int = 0
    size: int = 0
    is_file: bool = False
    is_dir: bool = False
    is_symlink: bool = False


def _normalize_path(path: str) -> list[str]:
    if not path.startswith("/"):
        raise ValueError("target paths must be absolute")
    if "\x00" in path:
        raise ValueError("NUL in path")
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError("path traversal is not allowed")
    return parts


def _detect_container() -> bool:
    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
        return True
    try:
        with open("/proc/1/cgroup", "r", encoding="utf-8", errors="replace") as fh:
            cg = fh.read(4096).lower()
        return any(m in cg for m in ("docker", "containerd", "kubepods", "lxc", "podman"))
    except OSError:
        return False


def _os_pretty_from_file(text: str) -> str | None:
    for line in text.splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip().strip('"')
    return None


class BaseTarget(ABC):
    info: TargetDescription

    @abstractmethod
    def read_file(self, path: str, max_bytes: int = MAX_FILE_BYTES) -> FileRead: ...

    @abstractmethod
    def stat(self, path: str) -> StatInfo: ...

    @abstractmethod
    def list_dir(self, path: str, max_entries: int = MAX_DIR_ENTRIES) -> list[DirEntry]: ...

    @abstractmethod
    def run(self, argv: Sequence[str], timeout: float = DEFAULT_CMD_TIMEOUT,
            max_output: int = MAX_OUTPUT_BYTES) -> CommandResult: ...

    def close(self) -> None:  # pragma: no cover - overridden where needed
        pass

    def __enter__(self) -> "BaseTarget":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class LocalTarget(BaseTarget):
    """Inspects this host. `scan_mode` is 'host', 'container' or 'host-filesystem'."""

    def __init__(self, root_prefix: str = "/", scan_mode: str = "host", label: str | None = None,
                 command_timeout: float = DEFAULT_CMD_TIMEOUT) -> None:
        if scan_mode not in ("host", "container", "host-filesystem"):
            raise ValueError("scan_mode must be host, container or host-filesystem")
        self.root = os.path.abspath(root_prefix)
        self.scan_mode = scan_mode
        self.command_timeout = command_timeout
        is_container = scan_mode == "container" or (_detect_container() if scan_mode == "host" else False)
        kernel = None
        try:
            kernel = os.uname().release
        except OSError:
            pass
        notes: list[str] = []
        if scan_mode == "container":
            notes.append("The worker is running in a container: files and services inspected are the container's, not the physical host's.")
        if scan_mode == "host-filesystem":
            notes.append("File-based checks read the host filesystem mounted read-only under " + self.root + "; command-based checks are unavailable.")
        self.info = TargetDescription(
            kind="local",
            label=label or ("worker container" if scan_mode == "container" else f"local host ({socket.gethostname()})"),
            hostname=socket.gethostname(),
            scan_scope=scan_mode,
            is_container=is_container if scan_mode != "host-filesystem" else False,
            os_pretty=None,
            kernel=kernel,
            notes=notes,
        )
        fr = self.read_file("/etc/os-release", 16384)
        if fr.ok and fr.content:
            self.info.os_pretty = _os_pretty_from_file(fr.content)

    def _resolve(self, path: str) -> str:
        parts = _normalize_path(path)
        full = os.path.join(self.root, *parts) if parts else self.root
        real_root = os.path.realpath(self.root)
        # For traversal we refuse symlinks that escape the root only on list_dir/read
        # of the final component? Kept simple: path is normalized; symlinks are
        # reported by stat() and never followed by the world-writable scan.
        if not os.path.abspath(full).startswith(os.path.abspath(self.root)):
            raise ValueError("path escapes root")
        return full if real_root else full

    def read_file(self, path: str, max_bytes: int = MAX_FILE_BYTES) -> FileRead:
        try:
            full = self._resolve(path)
        except ValueError as exc:
            return FileRead(path=path, error=str(exc))
        try:
            with open(full, "rb") as fh:
                data = fh.read(max_bytes + 1)
        except FileNotFoundError:
            return FileRead(path=path, error="not found")
        except IsADirectoryError:
            return FileRead(path=path, error="is a directory")
        except PermissionError:
            return FileRead(path=path, error="permission denied")
        except OSError as exc:
            return FileRead(path=path, error=f"read error: {exc.strerror or exc}")
        truncated = len(data) > max_bytes
        data = data[:max_bytes]
        return FileRead(path=path, content=data.decode("utf-8", errors="replace"),
                        bytes_read=len(data), truncated=truncated)

    def stat(self, path: str) -> StatInfo:
        try:
            full = self._resolve(path)
            st = os.lstat(full)
        except ValueError as exc:
            return StatInfo(path=path, error=str(exc))
        except FileNotFoundError:
            return StatInfo(path=path, exists=False, error="not found")
        except PermissionError:
            return StatInfo(path=path, exists=True, error="permission denied")
        except OSError as exc:
            return StatInfo(path=path, error=f"stat error: {exc.strerror or exc}")
        mode = st.st_mode
        return StatInfo(path=path, exists=True, mode=mode, uid=st.st_uid, gid=st.st_gid, size=st.st_size,
                        is_file=stat_mod.S_ISREG(mode), is_dir=stat_mod.S_ISDIR(mode),
                        is_symlink=stat_mod.S_ISLNK(mode))

    def list_dir(self, path: str, max_entries: int = MAX_DIR_ENTRIES) -> list[DirEntry]:
        full = self._resolve(path)
        try:
            entries: list[DirEntry] = []
            with os.scandir(full) as it:
                for i, de in enumerate(it):
                    if i >= max_entries:
                        break
                    try:
                        st = de.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    mode = st.st_mode
                    entries.append(DirEntry(name=de.name, mode=mode, uid=st.st_uid, gid=st.st_gid,
                                            size=st.st_size, is_file=stat_mod.S_ISREG(mode),
                                            is_dir=stat_mod.S_ISDIR(mode), is_symlink=stat_mod.S_ISLNK(mode)))
            return entries
        except FileNotFoundError as exc:
            raise TargetError("directory not found") from exc
        except PermissionError as exc:
            raise TargetError("permission denied") from exc
        except OSError as exc:
            raise TargetError(f"list error: {exc.strerror or exc}") from exc

    def run(self, argv: Sequence[str], timeout: float = DEFAULT_CMD_TIMEOUT,
            max_output: int = MAX_OUTPUT_BYTES) -> CommandResult:
        argv = list(argv)
        if self.scan_mode == "host-filesystem":
            return CommandResult(argv=argv, ok=False,
                                 error="command collectors are unavailable in host-filesystem scan mode")
        assert_allowed(argv)  # raises ReadOnlyViolation
        started = time.monotonic()
        env = {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LC_ALL": "C",
            "LANG": "C",
            "HOME": "/nonexistent",
        }
        try:
            proc = subprocess.run(argv, shell=False, capture_output=True, timeout=timeout,
                                  cwd="/", env=env, check=False)
        except FileNotFoundError:
            return CommandResult(argv=argv, ok=False, error="command not found",
                                 duration_ms=(time.monotonic() - started) * 1000)
        except subprocess.TimeoutExpired:
            return CommandResult(argv=argv, ok=False, timed_out=True, error=f"timed out after {timeout}s",
                                 duration_ms=(time.monotonic() - started) * 1000)
        except PermissionError:
            return CommandResult(argv=argv, ok=False, error="permission denied to execute",
                                 duration_ms=(time.monotonic() - started) * 1000)
        except OSError as exc:
            return CommandResult(argv=argv, ok=False, error=f"exec error: {exc.strerror or exc}",
                                 duration_ms=(time.monotonic() - started) * 1000)
        out = proc.stdout[:max_output]
        err = proc.stderr[:max_output]
        truncated = len(proc.stdout) > max_output or len(proc.stderr) > max_output
        return CommandResult(
            argv=argv, returncode=proc.returncode,
            stdout=out.decode("utf-8", errors="replace"),
            stderr=err.decode("utf-8", errors="replace"),
            ok=proc.returncode == 0, truncated=truncated,
            duration_ms=(time.monotonic() - started) * 1000,
        )


class SSHConnectionError(TargetError):
    code = "connection_failed"


class HostKeyUnverified(SSHConnectionError):
    code = "host_key_unverified"


class HostKeyMismatch(SSHConnectionError):
    code = "host_key_mismatch"

    def __init__(self, presented_fingerprint: str, presented_type: str, message: str = "") -> None:
        super().__init__(message or "presented host key does not match the pinned key")
        self.presented_fingerprint = presented_fingerprint
        self.presented_type = presented_type


class SSHAuthFailed(SSHConnectionError):
    code = "auth_failed"


def load_public_key(key_type: str, key_base64: str):
    """Build a paramiko PKey (public part) from stored type+base64."""
    import paramiko

    blob = base64.b64decode(key_base64.encode("ascii"), validate=True)
    if key_type == "ssh-ed25519":
        return paramiko.Ed25519Key(data=blob)
    if key_type.startswith("ecdsa-sha2-"):
        return paramiko.ECDSAKey(data=blob)
    if key_type == "ssh-rsa":
        return paramiko.RSAKey(data=blob)
    if key_type == "ssh-dss":
        if not hasattr(paramiko, "DSSKey"):
            raise ValueError("ssh-dss host keys are not supported by this paramiko version")
        return paramiko.DSSKey(data=blob)
    raise ValueError(f"unsupported host key type {key_type!r}")


class SSHTarget(BaseTarget):
    """Remote target over SSH. Host key must be pinned; commands are allowlisted."""

    def __init__(self, client, info: TargetDescription, command_timeout: float = DEFAULT_CMD_TIMEOUT) -> None:
        self._client = client
        self._sftp = None
        self.info = info
        self.command_timeout = command_timeout

    @classmethod
    def connect(cls, *, host: str, port: int = 22, username: str, password: str | None = None,
                pkey=None, pinned_key_type: str | None = None, pinned_key_base64: str | None = None,
                pinned_keys: list[tuple[str, str]] | None = None,
                connect_timeout: float = DEFAULT_CONNECT_TIMEOUT, command_timeout: float = DEFAULT_CMD_TIMEOUT,
                label: str | None = None) -> "SSHTarget":
        import paramiko

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        hostkey_name = f"[{host}]:{port}" if port != 22 else host
        to_add: list[tuple[str, str]] = list(pinned_keys or [])
        if pinned_key_type and pinned_key_base64:
            to_add.append((pinned_key_type, pinned_key_base64))
        for key_type, key_b64 in to_add:
            try:
                pkey_obj = load_public_key(key_type, key_b64)
            except Exception as exc:  # malformed stored key
                raise SSHConnectionError(f"invalid pinned host key: {exc}") from exc
            client.get_host_keys().add(hostkey_name, key_type, pkey_obj)
        try:
            client.connect(hostname=host, port=port, username=username, password=password, pkey=pkey,
                           timeout=connect_timeout, banner_timeout=connect_timeout,
                           auth_timeout=connect_timeout, look_for_keys=False, allow_agent=False)
        except paramiko.BadHostKeyException as exc:
            client.close()
            from .sshutil import fingerprint_sha256

            fp = fingerprint_sha256(exc.key)
            raise HostKeyMismatch(fp, exc.key.get_name(), "host key mismatch") from exc
        except paramiko.AuthenticationException as exc:
            client.close()
            raise SSHAuthFailed("authentication failed") from exc
        except paramiko.SSHException as exc:
            client.close()
            msg = str(exc)
            if "not found in known_hosts" in msg:
                raise HostKeyUnverified("host key is not pinned yet") from exc
            raise SSHConnectionError(f"ssh error: {msg[:200]}") from exc
        except (socket.timeout, TimeoutError) as exc:
            client.close()
            raise SSHConnectionError(f"connection timed out after {connect_timeout}s") from exc
        except OSError as exc:
            client.close()
            raise SSHConnectionError(f"connection failed: {exc.strerror or exc}") from exc

        info = TargetDescription(kind="ssh", label=label or f"{username}@{host}:{port}", hostname=host,
                                 scan_scope="remote", is_container=False,
                                 notes=["Remote inspection over SSH with a pinned host key and read-only commands."])
        target = cls(client, info, command_timeout=command_timeout)
        try:
            fr = target.read_file("/etc/os-release", 16384)
            if fr.ok and fr.content:
                target.info.os_pretty = _os_pretty_from_file(fr.content)
            kr = target.read_file("/proc/sys/kernel/osrelease", 1024)
            if kr.ok and kr.content:
                target.info.kernel = kr.content.strip()[:128]
            hnr = target.read_file("/proc/sys/kernel/hostname", 1024)
            if hnr.ok and hnr.content:
                target.info.hostname = hnr.content.strip()[:255]
        except Exception:
            pass
        return target

    def _get_sftp(self):
        if self._sftp is None:
            self._sftp = self._client.open_sftp()
            chan = self._sftp.get_channel()
            if chan is not None:
                chan.settimeout(max(self.command_timeout, 10.0))
        return self._sftp

    def read_file(self, path: str, max_bytes: int = MAX_FILE_BYTES) -> FileRead:
        try:
            _normalize_path(path)
            sftp = self._get_sftp()
            with sftp.open(path, "rb") as fh:
                fh.prefetch(max_bytes + 1)
                data = fh.read(max_bytes + 1)
        except FileNotFoundError:
            return FileRead(path=path, error="not found")
        except PermissionError:
            return FileRead(path=path, error="permission denied")
        except IsADirectoryError:
            return FileRead(path=path, error="is a directory")
        except Exception as exc:  # paramiko SFTPError / OSError / timeout
            return FileRead(path=path, error=f"read error: {str(exc)[:160]}")
        truncated = len(data) > max_bytes
        return FileRead(path=path, content=data[:max_bytes].decode("utf-8", errors="replace"),
                        bytes_read=min(len(data), max_bytes), truncated=truncated)

    def stat(self, path: str) -> StatInfo:
        try:
            _normalize_path(path)
            attr = self._get_sftp().lstat(path)
        except FileNotFoundError:
            return StatInfo(path=path, exists=False, error="not found")
        except Exception as exc:
            msg = str(exc)
            exists = "Permission denied" not in msg
            return StatInfo(path=path, exists=exists, error=f"stat error: {msg[:120]}")
        mode = attr.st_mode or 0
        return StatInfo(path=path, exists=True, mode=mode, uid=attr.st_uid or 0, gid=attr.st_gid or 0,
                        size=attr.st_size or 0, is_file=stat_mod.S_ISREG(mode), is_dir=stat_mod.S_ISDIR(mode),
                        is_symlink=stat_mod.S_ISLNK(mode))

    def list_dir(self, path: str, max_entries: int = MAX_DIR_ENTRIES) -> list[DirEntry]:
        try:
            _normalize_path(path)
            attrs = self._get_sftp().listdir_attr(path)
        except FileNotFoundError as exc:
            raise TargetError("directory not found") from exc
        except Exception as exc:
            raise TargetError(f"list error: {str(exc)[:120]}") from exc
        out: list[DirEntry] = []
        for attr in attrs[:max_entries]:
            mode = attr.st_mode or 0
            out.append(DirEntry(name=attr.filename, mode=mode, uid=attr.st_uid or 0, gid=attr.st_gid or 0,
                                size=attr.st_size or 0, is_file=stat_mod.S_ISREG(mode),
                                is_dir=stat_mod.S_ISDIR(mode), is_symlink=stat_mod.S_ISLNK(mode)))
        return out

    def run(self, argv: Sequence[str], timeout: float = DEFAULT_CMD_TIMEOUT,
            max_output: int = MAX_OUTPUT_BYTES) -> CommandResult:
        argv = list(argv)
        assert_allowed(argv)  # raises ReadOnlyViolation
        transport = self._client.get_transport()
        if transport is None or not transport.is_active():
            return CommandResult(argv=argv, ok=False, error="ssh transport is not active")
        command = shlex.join(argv)
        started = time.monotonic()
        stdout = bytearray()
        stderr = bytearray()
        truncated = False
        timed_out = False
        total_out = 0
        total_err = 0
        try:
            chan = transport.open_session()
            chan.settimeout(1.0)
            chan.exec_command(command)
            deadline = time.monotonic() + timeout
            while True:
                got = False
                if chan.recv_ready():
                    chunk = chan.recv(65536)
                    got = True
                    total_out += len(chunk)
                    if len(stdout) < max_output:
                        stdout.extend(chunk[: max_output - len(stdout)])
                    if total_out > max_output:
                        truncated = True
                if chan.recv_stderr_ready():
                    chunk = chan.recv_stderr(65536)
                    got = True
                    total_err += len(chunk)
                    if len(stderr) < max_output:
                        stderr.extend(chunk[: max_output - len(stderr)])
                    if total_err > max_output:
                        truncated = True
                if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                    break
                if time.monotonic() > deadline:
                    timed_out = True
                    break
                if not got:
                    time.sleep(0.02)
            if timed_out:
                chan.close()
                return CommandResult(argv=argv, ok=False, timed_out=True,
                                     error=f"timed out after {timeout}s",
                                     duration_ms=(time.monotonic() - started) * 1000)
            rc = chan.recv_exit_status()
            chan.close()
            return CommandResult(argv=argv, returncode=rc, stdout=stdout.decode("utf-8", errors="replace"),
                                 stderr=stderr.decode("utf-8", errors="replace"), ok=rc == 0,
                                 truncated=truncated, duration_ms=(time.monotonic() - started) * 1000)
        except Exception as exc:
            return CommandResult(argv=argv, ok=False, error=f"exec error: {str(exc)[:160]}",
                                 duration_ms=(time.monotonic() - started) * 1000)

    def close(self) -> None:
        try:
            if self._sftp is not None:
                self._sftp.close()
        except Exception:
            pass
        try:
            self._client.close()
        except Exception:
            pass
