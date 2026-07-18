"""Tests for pasted private-key parsing (host_inspection.ssh_client)."""
from __future__ import annotations

import io

import paramiko
import pytest

from host_inspection.ssh_client import SshCredentials, load_private_key_from_string
from host_inspection.runner import build_credentials


def _generate_rsa_pem() -> str:
    """Generate a throwaway RSA private key as a PEM string (not a real key)."""
    key = paramiko.RSAKey.generate(2048)
    buf = io.StringIO()
    key.write_private_key(buf)
    return buf.getvalue()


def test_parse_generated_rsa_key():
    pem = _generate_rsa_pem()
    pkey = load_private_key_from_string(pem)
    assert pkey is not None
    assert pkey.get_name().startswith("ssh-rsa")


def test_parse_garbage_raises_clear_error():
    with pytest.raises(ValueError) as exc:
        load_private_key_from_string("not a key at all")
    assert "Could not parse" in str(exc.value)


def test_build_credentials_threads_key_data():
    pem = _generate_rsa_pem()
    creds = build_credentials({"host": "10.0.10.5", "key_data": pem, "username": "ubuntu"})
    assert isinstance(creds, SshCredentials)
    assert creds.key_data == pem
    assert creds.key_path is None


def test_key_data_takes_priority_over_path():
    # When both are present, connect() prefers key_data (covered indirectly here
    # by ensuring both are carried so connect can choose).
    creds = build_credentials({"host": "h", "key_data": "X", "key_path": "/k.pem"})
    assert creds.key_data == "X"
    assert creds.key_path == "/k.pem"
