"""SMB analysis module — pure Python, no impacket dependency.

Probes TCP ports 445 (and optionally 139) to:
  - Detect SMBv1 support (SMBv1 Negotiate Protocol Request)
  - Enumerate SMB2 dialects supported (2.0.2, 2.1, 3.0, 3.0.2, 3.1.1)
  - Detect SMB2 signing required vs. optional

No credentials are required or used; only the Negotiate phase is performed.
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


# ──────────────────────────────────────────────────────────────────
# Wire-format constants
# ──────────────────────────────────────────────────────────────────

_SMB1_NEGOTIATE_REQUEST = (
    # NetBIOS session header (4 bytes)
    b"\x00"          # type = Session Message
    b"\x00\x00\x54"  # length = 84 (payload below)
    # SMBv1 header (32 bytes)
    b"\xff\x53\x4d\x42"  # Protocol = \xffSMB
    b"\x72"              # Command = NEGOTIATE (0x72)
    b"\x00\x00\x00\x00"  # NT Status
    b"\x18"              # Flags (path names are case insensitive)
    b"\x01\x28"          # Flags2
    b"\x00\x00"          # PID high
    b"\x00\x00\x00\x00\x00\x00\x00\x00"  # Security features
    b"\x00\x00"          # Reserved
    b"\xff\xff"          # TID
    b"\xfe\xff"          # PID low
    b"\x00\x00"          # UID
    b"\x40\x00"          # MID
    # Negotiate request body
    b"\x00"              # Word count = 0
    b"\x0c\x00"          # Byte count = 12
    b"\x02"              # Dialect buffer format = string (0x02)
    b"NT LM 0.12\x00"   # Dialect = "NT LM 0.12"
)

_SMB2_NEGOTIATE_REQUEST = (
    # NetBIOS session header (4 bytes)
    b"\x00"          # type = Session Message
    b"\x00\x00\x7a"  # length = 122 (payload below)
    # SMB2 header (64 bytes)
    b"\xfe\x53\x4d\x42"  # Protocol ID = 0xFE + "SMB"
    b"\x40\x00"          # StructureSize = 64
    b"\x00\x00"          # Credit charge = 0
    b"\x00\x00\x00\x00"  # Status = 0
    b"\x00\x00"          # Command = NEGOTIATE (0)
    b"\x00\x00"          # Credits requested = 0
    b"\x00\x00\x00\x00"  # Flags = 0
    b"\x00\x00\x00\x00"  # NextCommand = 0
    b"\x00\x00\x00\x00\x00\x00\x00\x00"  # MessageID = 0
    b"\x00\x00\x00\x00"  # Reserved = 0
    b"\x00\x00\x00\x00"  # TreeID = 0
    b"\x00\x00\x00\x00\x00\x00\x00\x00"  # SessionID = 0
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"  # Signature
    # SMB2 Negotiate request body (StructureSize=36)
    b"\x24\x00"  # StructureSize = 36
    b"\x05\x00"  # DialectCount = 5
    b"\x01\x00"  # SecurityMode = 1 (signing enabled)
    b"\x00\x00"  # Reserved
    b"\x7f\x00\x00\x00"  # Capabilities
    # Client GUID (16 bytes)
    b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"
    b"\x00\x00\x00\x00"  # ClientStartTime / NegotiateContextOffset
    # Dialects: 0x0202, 0x0210, 0x0300, 0x0302, 0x0311
    b"\x02\x02"  # SMB 2.0.2
    b"\x10\x02"  # SMB 2.1
    b"\x00\x03"  # SMB 3.0
    b"\x02\x03"  # SMB 3.0.2
    b"\x11\x03"  # SMB 3.1.1
)

# Dialect number → human-readable name
_DIALECT_MAP = {
    0x0202: "SMB2.0.2",
    0x0210: "SMB2.1",
    0x0300: "SMB3.0",
    0x0302: "SMB3.0.2",
    0x0311: "SMB3.1.1",
}


# ──────────────────────────────────────────────────────────────────
# Data classes
# ──────────────────────────────────────────────────────────────────

@dataclass
class SmbAnalysisResult:
    host: str
    port: int
    success: bool
    smb1_supported: bool = False
    dialects: List[str] = field(default_factory=list)
    signing_required: bool = False
    signing_enabled: bool = False
    max_dialect: Optional[str] = None
    error: Optional[str] = None


@dataclass
class SmbAnalysisReport:
    results: List[SmbAnalysisResult] = field(default_factory=list)


# ──────────────────────────────────────────────────────────────────
# Internal helpers
# ──────────────────────────────────────────────────────────────────

def _recv_exactly(sock: socket.socket, n: int) -> Optional[bytes]:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def _probe_smb1(host: str, port: int, timeout: float) -> bool:
    """Return True if the server responds with an SMBv1 Negotiate response."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(_SMB1_NEGOTIATE_REQUEST)
            header = _recv_exactly(sock, 4)
            if not header:
                return False
            msg_len = struct.unpack(">I", header)[0] & 0xFFFFFF
            if msg_len < 32:
                return False
            body = _recv_exactly(sock, min(msg_len, 512))
            if not body:
                return False
            # Valid SMBv1 response starts with \xffSMB + command 0x72
            if body[:4] == b"\xff\x53\x4d\x42" and body[4:5] == b"\x72":
                return True
    except OSError:
        pass
    return False


def _probe_smb2(
    host: str, port: int, timeout: float
) -> Tuple[List[str], bool, bool]:
    """Negotiate SMB2 and return (dialects, signing_required, signing_enabled).

    dialects: list of dialect names that the server reported it supports
    signing_required: server requires message signing
    signing_enabled: server has signing enabled (but not necessarily required)
    """
    dialects: List[str] = []
    signing_required = False
    signing_enabled = False
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(_SMB2_NEGOTIATE_REQUEST)
            nb_header = _recv_exactly(sock, 4)
            if not nb_header:
                return dialects, signing_required, signing_enabled
            msg_len = struct.unpack(">I", nb_header)[0] & 0xFFFFFF
            if msg_len < 68:
                return dialects, signing_required, signing_enabled
            body = _recv_exactly(sock, min(msg_len, 1024))
            if not body or len(body) < 68:
                return dialects, signing_required, signing_enabled
            # Must start with \xfeSMB
            if body[:4] != b"\xfe\x53\x4d\x42":
                return dialects, signing_required, signing_enabled
            # Status at offset 8 (4 bytes) — 0x00000000 = success
            status = struct.unpack_from("<I", body, 8)[0]
            if status != 0:
                return dialects, signing_required, signing_enabled
            # SMB2 Negotiate response body starts at offset 64 (after 64-byte header)
            if len(body) < 68:
                return dialects, signing_required, signing_enabled
            struct_size = struct.unpack_from("<H", body, 64)[0]
            if struct_size != 65:
                return dialects, signing_required, signing_enabled
            security_mode = struct.unpack_from("<H", body, 66)[0]
            # SecurityMode bit 0: signing enabled; bit 1: signing required
            signing_enabled = bool(security_mode & 0x01)
            signing_required = bool(security_mode & 0x02)
            # DialectRevision at offset 64+4=68 (after StructureSize + SecurityMode)
            if len(body) >= 70:
                dialect_rev = struct.unpack_from("<H", body, 68)[0]
                name = _DIALECT_MAP.get(dialect_rev)
                if name:
                    dialects = [name]
    except OSError:
        pass
    return dialects, signing_required, signing_enabled


# ──────────────────────────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────────────────────────

def analyze_smb(
    host: str,
    ports: Tuple[int, ...] = (445, 139),
    *,
    timeout: float = 5.0,
) -> SmbAnalysisReport:
    """Probe SMB on the given ports and return an SmbAnalysisReport."""
    report = SmbAnalysisReport()
    for port in ports:
        result = _probe_smb_port(host, port, timeout)
        report.results.append(result)
    return report


def _probe_smb_port(host: str, port: int, timeout: float) -> SmbAnalysisResult:
    smb1 = _probe_smb1(host, port, timeout)
    dialects, signing_required, signing_enabled = _probe_smb2(host, port, timeout)

    # If neither SMBv1 nor SMBv2 responded, the port is not SMB or is closed.
    success = smb1 or bool(dialects) or signing_required or signing_enabled
    max_dialect: Optional[str] = None
    if dialects:
        # dialects list has the server-chosen dialect (highest negotiated)
        dialect_order = list(_DIALECT_MAP.values())
        for d in reversed(dialect_order):
            if d in dialects:
                max_dialect = d
                break

    error: Optional[str] = None
    if not success:
        error = "no_smb_response"

    return SmbAnalysisResult(
        host=host,
        port=port,
        success=success,
        smb1_supported=smb1,
        dialects=dialects,
        signing_required=signing_required,
        signing_enabled=signing_enabled,
        max_dialect=max_dialect,
        error=error,
    )
