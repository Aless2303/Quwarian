"""Thin authenticated SSH client for credentialed host inspection.

This is intentionally a small wrapper around paramiko's high-level
``SSHClient`` that opens an authenticated session (key or password) and runs
read-only inspection commands. It is distinct from
``discovery_module/ssh_analysis.py``, which performs an *unauthenticated* SSH
key-exchange negotiation and never logs in — different purpose, different code.

All interpretation of command output lives in ``parsers.py``; this module only
moves bytes.
"""

from __future__ import annotations

import io
from dataclasses import dataclass
from typing import Optional

try:
    import paramiko
except ImportError:  # pragma: no cover - handled at runtime
    paramiko = None  # type: ignore[assignment]


@dataclass
class SshCredentials:
    """Connection parameters for an authenticated SSH session.

    Exactly one authentication method must be supplied, in priority order:
    ``key_data`` (the raw private-key text, e.g. a pasted ``.pem`` body),
    ``key_path`` (path to a private key file on the machine running the scan),
    or ``password`` (an SSH password).
    """

    host: str
    port: int = 22
    username: str = "root"
    password: Optional[str] = None
    key_path: Optional[str] = None
    key_data: Optional[str] = None
    key_passphrase: Optional[str] = None
    connect_timeout: float = 15.0
    command_timeout: float = 20.0


def load_private_key_from_string(key_str: str, passphrase: Optional[str] = None):
    """Parse a PEM/OpenSSH private key from a string into a paramiko key.

    Tries the common key types (RSA, Ed25519, ECDSA, DSS) so a pasted key of any
    of these works without the caller knowing the type in advance.
    """
    if paramiko is None:  # pragma: no cover
        raise RuntimeError("paramiko is required for credentialed host inspection")
    # Build the candidate list from whatever this paramiko version exposes
    # (DSSKey was removed in paramiko 4.x).
    candidates = [
        getattr(paramiko, name, None)
        for name in ("RSAKey", "Ed25519Key", "ECDSAKey", "DSSKey")
    ]
    last_error: Optional[Exception] = None
    for key_cls in [c for c in candidates if c is not None]:
        try:
            return key_cls.from_private_key(io.StringIO(key_str), password=passphrase)
        except Exception as exc:  # try the next type
            last_error = exc
    raise ValueError(
        f"Could not parse the pasted private key (tried RSA/Ed25519/ECDSA): {last_error}"
    )


@dataclass(frozen=True)
class CommandResult:
    """Result of a single remote command."""

    command: str
    exit_status: int
    stdout: str
    stderr: str

    @property
    def combined(self) -> str:
        """stdout and stderr joined — many tools (java -version, ssh -V) use stderr."""
        return (self.stdout or "") + (self.stderr or "")


class HostSshClient:
    """Open an authenticated SSH session and run inspection commands.

    Usable as a context manager::

        with HostSshClient(creds) as client:
            result = client.run("openssl version")
    """

    def __init__(self, credentials: SshCredentials) -> None:
        if paramiko is None:  # pragma: no cover
            raise RuntimeError("paramiko is required for credentialed host inspection")
        self.credentials = credentials
        self._client: Optional["paramiko.SSHClient"] = None

    def connect(self) -> None:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        creds = self.credentials
        connect_kwargs = {
            "hostname": creds.host,
            "port": creds.port,
            "username": creds.username,
            "timeout": creds.connect_timeout,
            "allow_agent": False,
            "look_for_keys": False,
        }
        if creds.key_data:
            connect_kwargs["pkey"] = load_private_key_from_string(
                creds.key_data, creds.key_passphrase
            )
        elif creds.key_path:
            connect_kwargs["key_filename"] = creds.key_path
            if creds.key_passphrase:
                connect_kwargs["passphrase"] = creds.key_passphrase
        elif creds.password is not None:
            connect_kwargs["password"] = creds.password
        else:
            raise ValueError("One of key_data, key_path or password must be provided")
        client.connect(**connect_kwargs)
        self._client = client

    def run(self, command: str) -> CommandResult:
        if self._client is None:
            raise RuntimeError("SSH client is not connected")
        stdin, stdout, stderr = self._client.exec_command(
            command, timeout=self.credentials.command_timeout
        )
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        status = stdout.channel.recv_exit_status()
        return CommandResult(command=command, exit_status=status, stdout=out, stderr=err)

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None

    def __enter__(self) -> "HostSshClient":
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
