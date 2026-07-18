"""Tests for SMB analysis module — pure Python, no live network required."""
from __future__ import annotations

import socket
import threading
import unittest

from discovery_module.smb_analysis import (
    _probe_smb1,
    _probe_smb2,
    analyze_smb,
)

_ZEROS8  = b"\x00\x00\x00\x00\x00\x00\x00\x00"
_ZEROS16 = _ZEROS8 + _ZEROS8
_ZEROS4  = b"\x00\x00\x00\x00"


# ──────────────────────────────────────────────────────────────────
# Helper: minimal TCP server that sends a canned response
# ──────────────────────────────────────────────────────────────────

class _TcpServer:
    """Listens on a random port, replies with `response` to every connection."""

    def __init__(self, response: bytes):
        self._response = response
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self.port: int = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        try:
            while True:
                try:
                    conn, _ = self._sock.accept()
                except OSError:
                    break
                with conn:
                    try:
                        conn.recv(4096)
                        conn.sendall(self._response)
                    except OSError:
                        pass
        except Exception:
            pass

    def close(self):
        self._sock.close()


def _smb1_ok_response() -> bytes:
    """Minimal valid SMBv1 Negotiate response."""
    body = (
        b"\xff\x53\x4d\x42"                   # Protocol: \xffSMB
        + b"\x72"                              # Command: NEGOTIATE
        + b"\x00\x00\x00\x00"                 # NT Status: SUCCESS
        + b"\x88\x01\xc8\x00"                 # Flags
        + b"\x00\x00"                          # Flags2
        + b"\x00\x00"                          # PID high
        + _ZEROS8                              # Security (8 bytes)
        + b"\x00\x00"                          # Reserved
        + b"\x00\x00"                          # TID
        + b"\x00\x00"                          # PID low
        + b"\x00\x00"                          # UID
        + b"\x00\x00"                          # MID
        + b"\x01"                              # WordCount = 1
        + b"\x07\x00"                          # DialectIndex = 7
        + b"\x00\x00"                          # ByteCount = 0
    )
    nb_length = len(body).to_bytes(3, "big")
    return b"\x00" + nb_length + body


def _smb2_response(security_mode: bytes, dialect: bytes) -> bytes:
    """Build a minimal SMB2 Negotiate response."""
    # 64-byte SMB2 header
    smb2_header = (
        b"\xfe\x53\x4d\x42"   # Protocol ID: \xfeSMB
        + b"\x40\x00"         # StructureSize = 64
        + b"\x00\x00"         # Credit charge
        + _ZEROS4             # Status = SUCCESS
        + b"\x00\x00"         # Command = NEGOTIATE (0)
        + b"\x01\x00"         # Credits granted
        + _ZEROS4             # Flags
        + _ZEROS4             # NextCommand
        + _ZEROS8             # MessageID
        + _ZEROS4             # Reserved
        + _ZEROS4             # TreeID
        + _ZEROS8             # SessionID
        + _ZEROS16            # Signature (16 bytes)
    )
    # SMB2 Negotiate response body
    smb2_body = (
        b"\x41\x00"           # StructureSize = 65
        + security_mode       # SecurityMode (2 bytes)
        + dialect             # DialectRevision (2 bytes)
        + b"\x00\x00"         # NegotiateContextCount
        + _ZEROS16            # ServerGuid (16 bytes)
        + b"\x7f\x00\x00\x00" # Capabilities
        + b"\x00\x00\x10\x00" # MaxTransactSize
        + b"\x00\x00\x10\x00" # MaxReadSize
        + b"\x00\x00\x10\x00" # MaxWriteSize
        + _ZEROS8             # SystemTime
        + _ZEROS8             # ServerStartTime
        + b"\x80\x00"         # SecurityBufferOffset
        + b"\x00\x00"         # SecurityBufferLength
        + _ZEROS4             # NegotiateContextOffset
    )
    payload = smb2_header + smb2_body
    nb_length = len(payload).to_bytes(3, "big")
    return b"\x00" + nb_length + payload


def _smb2_ok_response() -> bytes:
    """SMB2 response: signing enabled (0x01), NOT required. Dialect SMB3.1.1."""
    return _smb2_response(
        security_mode=b"\x01\x00",  # signing enabled, not required
        dialect=b"\x11\x03",        # SMB3.1.1
    )


def _smb2_signing_required_response() -> bytes:
    """SMB2 response: signing required (0x03). Dialect SMB2.0.2."""
    return _smb2_response(
        security_mode=b"\x03\x00",  # signing enabled + required
        dialect=b"\x02\x02",        # SMB2.0.2
    )


# ──────────────────────────────────────────────────────────────────
# Test: SMBv1 detection
# ──────────────────────────────────────────────────────────────────

class TestSmbv1Probe(unittest.TestCase):
    def test_smb1_detected(self):
        srv = _TcpServer(_smb1_ok_response())
        try:
            result = _probe_smb1("127.0.0.1", srv.port, timeout=3.0)
            self.assertTrue(result, "Should detect SMBv1 when server responds with \\xffSMB")
        finally:
            srv.close()

    def test_smb1_not_detected_on_smb2_response(self):
        srv = _TcpServer(_smb2_ok_response())
        try:
            result = _probe_smb1("127.0.0.1", srv.port, timeout=3.0)
            self.assertFalse(result, "SMBv2 response should not trigger SMBv1 detection")
        finally:
            srv.close()

    def test_smb1_not_detected_on_closed_port(self):
        result = _probe_smb1("127.0.0.1", 1, timeout=0.3)
        self.assertFalse(result)

    def test_smb1_not_detected_on_garbage_response(self):
        srv = _TcpServer(b"\x00\x00\x00\x10" + b"\xde\xad\xbe\xef" * 4)
        try:
            result = _probe_smb1("127.0.0.1", srv.port, timeout=3.0)
            self.assertFalse(result)
        finally:
            srv.close()


# ──────────────────────────────────────────────────────────────────
# Test: SMBv2 detection
# ──────────────────────────────────────────────────────────────────

class TestSmbv2Probe(unittest.TestCase):
    def test_smb2_signing_not_required(self):
        srv = _TcpServer(_smb2_ok_response())
        try:
            dialects, signing_req, signing_en = _probe_smb2("127.0.0.1", srv.port, timeout=3.0)
            self.assertFalse(signing_req, "SecurityMode=0x01 → signing not required")
            self.assertTrue(signing_en, "SecurityMode=0x01 → signing enabled")
        finally:
            srv.close()

    def test_smb2_signing_required(self):
        srv = _TcpServer(_smb2_signing_required_response())
        try:
            dialects, signing_req, signing_en = _probe_smb2("127.0.0.1", srv.port, timeout=3.0)
            self.assertTrue(signing_req, "SecurityMode=0x03 → signing required")
            self.assertTrue(signing_en, "SecurityMode=0x03 → signing enabled")
        finally:
            srv.close()

    def test_smb2_dialect_parsed_311(self):
        srv = _TcpServer(_smb2_ok_response())
        try:
            dialects, _, _ = _probe_smb2("127.0.0.1", srv.port, timeout=3.0)
            self.assertIn("SMB3.1.1", dialects, "SMB3.1.1 dialect should be parsed")
        finally:
            srv.close()

    def test_smb2_dialect_parsed_202(self):
        srv = _TcpServer(_smb2_signing_required_response())
        try:
            dialects, _, _ = _probe_smb2("127.0.0.1", srv.port, timeout=3.0)
            self.assertIn("SMB2.0.2", dialects, "SMB2.0.2 dialect should be parsed")
        finally:
            srv.close()

    def test_smb2_no_response(self):
        dialects, signing_req, signing_en = _probe_smb2("127.0.0.1", 1, timeout=0.3)
        self.assertEqual(dialects, [])
        self.assertFalse(signing_req)
        self.assertFalse(signing_en)


# ──────────────────────────────────────────────────────────────────
# Test: analyze_smb() — integration
# ──────────────────────────────────────────────────────────────────

class TestAnalyzeSmb(unittest.TestCase):
    def test_smb1_detected_via_analyze(self):
        srv = _TcpServer(_smb1_ok_response())
        try:
            report = analyze_smb("127.0.0.1", ports=(srv.port,), timeout=3.0)
            self.assertEqual(len(report.results), 1)
            result = report.results[0]
            self.assertTrue(result.smb1_supported)
            self.assertTrue(result.success)
        finally:
            srv.close()

    def test_no_smb_on_closed_port(self):
        report = analyze_smb("127.0.0.1", ports=(1,), timeout=0.3)
        self.assertEqual(len(report.results), 1)
        result = report.results[0]
        self.assertFalse(result.success)
        self.assertEqual(result.error, "no_smb_response")

    def test_smb2_signing_required_result(self):
        srv = _TcpServer(_smb2_signing_required_response())
        try:
            report = analyze_smb("127.0.0.1", ports=(srv.port,), timeout=3.0)
            result = report.results[0]
            self.assertTrue(result.success)
            self.assertTrue(result.signing_required)
            self.assertTrue(result.signing_enabled)
            self.assertFalse(result.smb1_supported)
        finally:
            srv.close()

    def test_empty_ports_returns_empty_report(self):
        report = analyze_smb("127.0.0.1", ports=(), timeout=1.0)
        self.assertEqual(len(report.results), 0)

    def test_max_dialect_smb311(self):
        srv = _TcpServer(_smb2_ok_response())
        try:
            report = analyze_smb("127.0.0.1", ports=(srv.port,), timeout=3.0)
            result = report.results[0]
            self.assertEqual(result.max_dialect, "SMB3.1.1")
        finally:
            srv.close()

    def test_max_dialect_smb202(self):
        srv = _TcpServer(_smb2_signing_required_response())
        try:
            report = analyze_smb("127.0.0.1", ports=(srv.port,), timeout=3.0)
            result = report.results[0]
            self.assertEqual(result.max_dialect, "SMB2.0.2")
        finally:
            srv.close()

    def test_smb2_signing_not_required_no_smb1(self):
        srv = _TcpServer(_smb2_ok_response())
        try:
            report = analyze_smb("127.0.0.1", ports=(srv.port,), timeout=3.0)
            result = report.results[0]
            self.assertFalse(result.smb1_supported)
            self.assertFalse(result.signing_required)
            self.assertTrue(result.signing_enabled)
        finally:
            srv.close()


# ──────────────────────────────────────────────────────────────────
# Test: _run_smb() ports filter (no live scan needed)
# ──────────────────────────────────────────────────────────────────

class TestRunSmbPortFilter(unittest.TestCase):
    def _make_target(self):
        import ipaddress
        from discovery_module.target_parser import Target
        return Target(value=ipaddress.IPv4Address("127.0.0.1"), kind="ip", source="127.0.0.1")

    def test_non_smb_ports_skipped(self):
        """_run_smb returns (None, []) when no SMB ports are in open_ports."""
        import argparse
        import sys
        import os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
        from run_full_scan import _run_smb

        target = self._make_target()
        args = argparse.Namespace(smb_timeout=1.0)
        open_ports = [22, 80, 443]
        report, lines = _run_smb(target, open_ports, "127.0.0.1", args)
        self.assertIsNone(report)
        self.assertEqual(lines, [])

    def test_smb_port_445_selected(self):
        """_run_smb calls analyze_smb when port 445 is open."""
        import argparse
        import sys
        import os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
        from run_full_scan import _run_smb

        target = self._make_target()
        args = argparse.Namespace(smb_timeout=0.1)
        open_ports = [445]
        report, lines = _run_smb(target, open_ports, "127.0.0.1", args)
        self.assertIsNotNone(report)


if __name__ == "__main__":
    unittest.main()
