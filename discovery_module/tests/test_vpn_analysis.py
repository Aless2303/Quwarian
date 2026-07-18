import ipaddress
import struct
import unittest
from unittest.mock import patch

from discovery_module.vpn_analysis import (
    VpnAnalysisConfig,
    VpnProbeResult,
    analyze_vpn_from_scans,
    analyze_vpn_services,
    _is_openvpn_response,
    _parse_ike_response,
    _parse_ike_transforms,
    _ikev2_transform,
    _ikev2_sa_payload,
    _build_ikev2_packet,
    _build_mega_ikev2_sa_payload,
    _build_mega_ikev2_packet,
    _extract_accepted_transforms,
    _ikev2_enumerate_suites,
    _MEGA_ENCR_TRANSFORMS,
    _MEGA_PRF_TRANSFORMS,
    _MEGA_INTEG_TRANSFORMS,
    _MEGA_DH_TRANSFORMS,
)
from discovery_module.target_parser import Target


class TestVpnAnalysis(unittest.TestCase):
    def test_vpn_services_filters_ports(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.1"), kind="ip", source="10.0.0.1")
        calls = []

        def probe(host, port, config, service, protocol):
            calls.append((host, port, service, protocol))
            return VpnProbeResult(
                success=True,
                response_hex="deadbeef",
                metadata={"version": "0x20"},
                error=None,
            )

        report = analyze_vpn_services(
            target,
            ports=[("udp", 500), ("udp", 1234)],
            config=VpnAnalysisConfig(max_workers=1),
            probe=probe,
        )

        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].port, 500)
        self.assertEqual(calls[0][1], 500)

    def test_vpn_from_scans(self) -> None:
        target = Target(value=ipaddress.IPv4Address("10.0.0.2"), kind="ip", source="10.0.0.2")

        def probe(host, port, config, service, protocol):
            return VpnProbeResult(
                success=False,
                response_hex=None,
                metadata={},
                error="no_response",
            )

        with patch("discovery_module.vpn_analysis.scan_tcp_ports") as mocked_scan:
            mocked_scan.return_value.open_ports = [443]
            mocked_scan.return_value.phantom_detected = False
            mocked_scan.return_value.phantom_details = None
            mocked_scan.return_value.closed_ports = []
            mocked_scan.return_value.scanned_ports = [443]
            mocked_scan.return_value.phantom_probe_ports = []

            _, report = analyze_vpn_from_scans(
                target,
                analysis_config=VpnAnalysisConfig(max_workers=1),
                probe=probe,
            )

        ports = {(result.protocol, result.port) for result in report.results}
        self.assertIn(("tcp", 443), ports)
        self.assertGreaterEqual(len(report.results), 1)

    def test_failed_probes_included_without_require_response(self) -> None:
        """When require_response=False (default), failed probes appear in results."""
        target = Target(value=ipaddress.IPv4Address("10.0.0.3"), kind="ip", source="10.0.0.3")

        def probe(host, port, config, service, protocol):
            return VpnProbeResult(
                success=False, response_hex=None, metadata={}, error="no_response",
            )

        report = analyze_vpn_services(
            target,
            ports=[("udp", 500), ("udp", 4500), ("udp", 1194), ("udp", 51820)],
            config=VpnAnalysisConfig(max_workers=1, require_response=False),
            probe=probe,
        )
        # All 4 UDP probes should be in results even though they failed
        self.assertEqual(len(report.results), 4)
        for r in report.results:
            self.assertFalse(r.success)
            self.assertEqual(r.error, "no_response")

    def test_failed_probes_hidden_with_require_response(self) -> None:
        """When require_response=True, failed probes are excluded from results."""
        target = Target(value=ipaddress.IPv4Address("10.0.0.4"), kind="ip", source="10.0.0.4")

        def probe(host, port, config, service, protocol):
            return VpnProbeResult(
                success=False, response_hex=None, metadata={}, error="no_response",
            )

        report = analyze_vpn_services(
            target,
            ports=[("udp", 500), ("udp", 4500)],
            config=VpnAnalysisConfig(max_workers=1, require_response=True),
            probe=probe,
        )
        self.assertEqual(len(report.results), 0)


class TestOpenVpnResponseValidation(unittest.TestCase):
    """Verify _is_openvpn_response rejects HTTP/plaintext false positives."""

    def test_rejects_http_400_body(self):
        """nginx HTTP 400 after 2-byte length consumed as header."""
        body = b"TP/1.1 400 Bad Request\r\nServer: nginx/1.18.0\r\nDate:"
        self.assertFalse(_is_openvpn_response(body))

    def test_rejects_full_http_response(self):
        self.assertFalse(_is_openvpn_response(b"HTTP/1.1 400 Bad Request"))

    def test_rejects_ssh_banner(self):
        self.assertFalse(_is_openvpn_response(b"SSH-2.0-OpenSSH_8.9p1"))

    def test_rejects_smtp_banner(self):
        self.assertFalse(_is_openvpn_response(b"220 mail.example.com ESMTP"))

    def test_rejects_empty(self):
        self.assertFalse(_is_openvpn_response(b""))

    def test_rejects_single_byte(self):
        self.assertFalse(_is_openvpn_response(b"\x28"))

    def test_rejects_opcode_zero(self):
        self.assertFalse(_is_openvpn_response(b"\x00\x00\x00"))

    def test_rejects_opcode_out_of_range(self):
        """Opcode 11+ is invalid."""
        self.assertFalse(_is_openvpn_response(b"\x58\x00\x00"))

    def test_accepts_hard_reset_server_v2(self):
        """Opcode 5 (P_CONTROL_HARD_RESET_SERVER_V2) = 0x28."""
        data = b"\x28" + bytes(range(1, 20))  # binary session ID
        self.assertTrue(_is_openvpn_response(data))

    def test_accepts_soft_reset_v1(self):
        """Opcode 6 (P_CONTROL_SOFT_RESET_V1) = 0x30."""
        data = b"\x30\x00\x01\x02\x03"
        self.assertTrue(_is_openvpn_response(data))

    def test_accepts_control_v1(self):
        """Opcode 4 (P_CONTROL_V1) = 0x20."""
        data = b"\x20\x00\x01\x02\x03"
        self.assertTrue(_is_openvpn_response(data))


class TestIkeTransformEncoding(unittest.TestCase):
    """Verify IKEv2 transform/SA encoding per RFC 7296."""

    def test_transform_basic_8bytes(self):
        t = _ikev2_transform(1, 3, last=True)  # ENCR 3DES
        self.assertEqual(len(t), 8)
        # last=True → next_payload=0x00
        self.assertEqual(t[0], 0x00)
        length = struct.unpack(">H", t[2:4])[0]
        self.assertEqual(length, 8)
        self.assertEqual(t[4], 1)  # transform type = ENCR
        transform_id = struct.unpack(">H", t[6:8])[0]
        self.assertEqual(transform_id, 3)  # 3DES

    def test_transform_with_key_length_12bytes(self):
        t = _ikev2_transform(1, 12, last=False, key_length=256)  # AES-CBC-256
        self.assertEqual(len(t), 12)
        self.assertEqual(t[0], 0x03)  # not last
        length = struct.unpack(">H", t[2:4])[0]
        self.assertEqual(length, 12)
        # Key length attribute: 0x800E = 32782
        attr_type = struct.unpack(">H", t[8:10])[0]
        self.assertEqual(attr_type, 0x800E)
        key_len = struct.unpack(">H", t[10:12])[0]
        self.assertEqual(key_len, 256)

    def test_sa_payload_length_consistency(self):
        sa = _ikev2_sa_payload([
            (1, 12, 128),
            (2, 2),
            (3, 2),
            (4, 2),
        ])
        sa_length = struct.unpack(">H", sa[2:4])[0]
        self.assertEqual(sa_length, len(sa))

    def test_build_packet_length_consistency(self):
        pkt = _build_ikev2_packet(_ikev2_sa_payload([
            (1, 3),
            (2, 1),
            (3, 1),
            (4, 1),
        ]), dh_group=1)
        total_len = struct.unpack(">I", pkt[24:28])[0]
        self.assertEqual(total_len, len(pkt))
        # IKEv2 SA_INIT
        self.assertEqual(pkt[17], 0x20)  # version
        self.assertEqual(pkt[18], 0x22)  # exchange_type
        self.assertEqual(pkt[16], 33)    # first payload = SA

    def test_packet_has_ke_and_nonce(self):
        """SA_INIT must contain SA + KE + Nonce payloads."""
        pkt = _build_ikev2_packet(_ikev2_sa_payload([
            (1, 12, 128), (2, 2), (3, 2), (4, 2),
        ]), dh_group=2)
        # Walk the payload chain from header
        next_p = pkt[16]  # first payload type from IKE header
        offset = 28
        payload_types_seen = []
        while next_p != 0 and offset + 4 <= len(pkt):
            payload_types_seen.append(next_p)
            next_p = pkt[offset]
            plen = struct.unpack(">H", pkt[offset + 2: offset + 4])[0]
            offset += plen
        self.assertIn(33, payload_types_seen)  # SA
        self.assertIn(34, payload_types_seen)  # KE
        self.assertIn(40, payload_types_seen)  # Nonce


class TestIkeResponseParsing(unittest.TestCase):
    """Verify IKE response parsing with human-readable output."""

    def _build_ike_header(self, *, version=0x20, exchange=0x22, flags=0x20,
                          next_payload=0, payload=b""):
        import os
        header = (
            os.urandom(8)          # initiator SPI
            + os.urandom(8)        # responder SPI
            + bytes([next_payload])
            + bytes([version])
            + bytes([exchange])
            + bytes([flags])
            + b"\x00\x00\x00\x00"  # message ID
            + struct.pack(">I", 28 + len(payload))
        )
        return header + payload

    def test_ikev2_exchange_type_human_readable(self):
        data = self._build_ike_header(version=0x20, exchange=0x22, flags=0x20)
        meta = _parse_ike_response(data)
        self.assertEqual(meta["ike_version"], "IKEv2")
        self.assertEqual(meta["exchange_type"], "IKE_SA_INIT")
        self.assertIn("response", meta["flags"])

    def test_ikev1_exchange_type(self):
        data = self._build_ike_header(version=0x10, exchange=0x02, flags=0x00)
        meta = _parse_ike_response(data)
        self.assertEqual(meta["ike_version"], "IKEv1")
        self.assertEqual(meta["exchange_type"], "IDENTITY_PROTECT")

    def test_ikev2_notify_parsed(self):
        """IKEv2 Notify payload (type 41) should be parsed."""
        # Notify payload: generic header (4) + proto_id(1) + spi_size(1) + notify_type(2)
        # Notify type 7 = INVALID_SYNTAX
        notify_payload = struct.pack(">BBH", 0x00, 0x00, 8) + struct.pack(">BBH", 0, 0, 7)
        data = self._build_ike_header(
            version=0x20, exchange=0x22, flags=0x20,
            next_payload=41,  # Notify
            payload=notify_payload,
        )
        meta = _parse_ike_response(data)
        self.assertIn("notifications", meta)
        self.assertIn("notify:INVALID_SYNTAX", meta["notifications"])

    def test_ikev2_sa_proposal_parsed(self):
        """IKEv2 SA payload with accepted proposal should be parsed."""
        # Build a minimal SA response with 1 proposal + 1 transform (ENCR AES-CBC-128)
        transform = _ikev2_transform(1, 12, last=True, key_length=128)
        proposal_length = 8 + len(transform)
        proposal = struct.pack(">BBHBBBB", 0x00, 0x00, proposal_length, 0x01, 0x01, 0x00, 1) + transform
        sa_length = 4 + len(proposal)
        sa_payload = struct.pack(">BBH", 0x00, 0x00, sa_length) + proposal
        data = self._build_ike_header(
            version=0x20, exchange=0x22, flags=0x20,
            next_payload=33,  # SA
            payload=sa_payload,
        )
        meta = _parse_ike_response(data)
        self.assertIn("proposals", meta)
        self.assertIn("ENCR:AES-CBC(128)", meta["proposals"])

    def test_parse_transforms_key_length(self):
        """Verify key length attribute is shown in transform names."""
        transforms = (
            _ikev2_transform(1, 12, last=False, key_length=256)
            + _ikev2_transform(2, 5, last=False)
            + _ikev2_transform(3, 12, last=False)
            + _ikev2_transform(4, 14, last=True)
        )
        result = _parse_ike_transforms(transforms)
        self.assertEqual(result, [
            "ENCR:AES-CBC(256)",
            "PRF:PRF-HMAC-SHA2-256",
            "INTEG:HMAC-SHA2-256-128",
            "DH:MODP2048",
        ])

    def test_too_short_data(self):
        meta = _parse_ike_response(b"\x00" * 10)
        self.assertEqual(meta, {})


class TestMegaProposal(unittest.TestCase):
    """Tests for the IKEv2 mega-proposal builder."""

    def test_mega_sa_contains_all_transform_types(self):
        """Mega SA should include ENCR, PRF, INTEG, and DH transforms."""
        sa, dh = _build_mega_ikev2_sa_payload()
        self.assertIsInstance(sa, bytes)
        self.assertGreater(len(sa), 100)
        # dh should be a valid group number
        self.assertIsInstance(dh, int)
        self.assertGreater(dh, 0)

    def test_mega_sa_excludes_encr(self):
        """Excluding ENCR transforms should produce a smaller SA."""
        sa_full, _ = _build_mega_ikev2_sa_payload()
        # Exclude AES-CBC-256
        sa_reduced, _ = _build_mega_ikev2_sa_payload(exclude_encr=[(1, 12, 256)])
        self.assertLess(len(sa_reduced), len(sa_full))

    def test_mega_sa_empty_when_all_excluded(self):
        """Excluding all ENCR transforms should return empty."""
        sa, dh = _build_mega_ikev2_sa_payload(exclude_encr=list(_MEGA_ENCR_TRANSFORMS))
        self.assertEqual(sa, b"")

    def test_mega_packet_valid_ike_header(self):
        """Full mega packet has correct IKE header structure."""
        pkt = _build_mega_ikev2_packet()
        self.assertIsNotNone(pkt)
        self.assertGreater(len(pkt), 28)
        # version = IKEv2
        self.assertEqual(pkt[17], 0x20)
        # exchange = IKE_SA_INIT
        self.assertEqual(pkt[18], 0x22)
        # total length matches
        total_len = struct.unpack(">I", pkt[24:28])[0]
        self.assertEqual(total_len, len(pkt))

    def test_mega_packet_none_when_all_excluded(self):
        pkt = _build_mega_ikev2_packet(exclude_encr=list(_MEGA_ENCR_TRANSFORMS))
        self.assertIsNone(pkt)


class TestExtractAcceptedTransforms(unittest.TestCase):
    """Tests for _extract_accepted_transforms."""

    def test_full_suite(self):
        metadata = {
            "proposals": "ENCR:AES-CBC(256),PRF:PRF-HMAC-SHA2-256,INTEG:HMAC-SHA2-256-128,DH:MODP2048",
        }
        result = _extract_accepted_transforms(metadata)
        self.assertIsNotNone(result)
        self.assertEqual(result[1], (1, 12, 256))   # ENCR AES-CBC-256
        self.assertEqual(result[2], (2, 5))          # PRF SHA2-256
        self.assertEqual(result[3], (3, 12))         # INTEG SHA2-256-128
        self.assertEqual(result[4], (4, 14))         # DH MODP2048

    def test_gcm_suite(self):
        metadata = {
            "proposals": "ENCR:AES-GCM-16(256),PRF:PRF-HMAC-SHA2-512,INTEG:NONE,DH:ECP256",
        }
        result = _extract_accepted_transforms(metadata)
        self.assertIsNotNone(result)
        self.assertEqual(result[1], (1, 20, 256))    # ENCR AES-GCM-16-256
        self.assertEqual(result[4], (4, 19))          # DH ECP256
        # INTEG NONE has id 0
        self.assertIn(3, result)

    def test_3des_suite(self):
        metadata = {
            "proposals": "ENCR:3DES,PRF:PRF-HMAC-MD5,INTEG:HMAC-MD5-96,DH:MODP768",
        }
        result = _extract_accepted_transforms(metadata)
        self.assertIsNotNone(result)
        self.assertEqual(result[1], (1, 3))           # ENCR 3DES (no key length)
        self.assertEqual(result[4], (4, 1))            # DH MODP768

    def test_empty_proposals(self):
        result = _extract_accepted_transforms({"proposals": ""})
        self.assertIsNone(result)

    def test_missing_proposals_key(self):
        result = _extract_accepted_transforms({})
        self.assertIsNone(result)

    def test_multi_suite_takes_first(self):
        metadata = {
            "proposals": "ENCR:AES-CBC(256),DH:MODP2048;ENCR:3DES,DH:MODP768",
        }
        result = _extract_accepted_transforms(metadata)
        self.assertIsNotNone(result)
        # Should take first suite
        self.assertEqual(result[1], (1, 12, 256))
        self.assertEqual(result[4], (4, 14))


class TestIkev2EnumerateSuites(unittest.TestCase):
    """Test iterative IKE cipher suite enumeration."""

    def test_single_suite_accepted(self):
        """Server accepts one suite then rejects."""
        config = VpnAnalysisConfig(timeout_seconds=1.0, enumerate_suites=True, max_ike_iterations=5)

        call_count = [0]

        def fake_udp_exchange(host, port, payload, timeout):
            call_count[0] += 1
            if call_count[0] == 1:
                # First call: build a response with SA payload containing accepted transforms
                transforms = (
                    _ikev2_transform(1, 12, last=False, key_length=256)
                    + _ikev2_transform(2, 5, last=False)
                    + _ikev2_transform(3, 12, last=False)
                    + _ikev2_transform(4, 14, last=True)
                )
                proposal_length = 8 + len(transforms)
                proposal = struct.pack(">BBHBBBB", 0x00, 0x00, proposal_length, 0x01, 0x01, 0x00, 4) + transforms
                sa_length = 4 + len(proposal)
                # Chain: SA(next=0)
                sa_payload = struct.pack(">BBH", 0x00, 0x00, sa_length) + proposal
                # IKE header
                import os
                header = (
                    os.urandom(8) + os.urandom(8)
                    + bytes([33])  # next = SA
                    + bytes([0x20, 0x22, 0x20])  # version, exchange, flags
                    + b"\x00\x00\x00\x00"
                    + struct.pack(">I", 28 + len(sa_payload))
                )
                return header + sa_payload
            else:
                # Second call: NO_PROPOSAL_CHOSEN notify
                notify_body = struct.pack(">BBH", 0, 0, 14)  # notify type 14
                notify_payload = struct.pack(">BBH", 0x00, 0x00, 4 + len(notify_body)) + notify_body
                import os
                header = (
                    os.urandom(8) + os.urandom(8)
                    + bytes([41])  # next = Notify
                    + bytes([0x20, 0x22, 0x20])
                    + b"\x00\x00\x00\x00"
                    + struct.pack(">I", 28 + len(notify_payload))
                )
                return header + notify_payload

        with patch("discovery_module.vpn_analysis._udp_exchange", side_effect=fake_udp_exchange):
            suites = _ikev2_enumerate_suites("10.0.0.1", 500, config, "ike")

        self.assertEqual(len(suites), 1)
        self.assertIn("proposals", suites[0])
        self.assertIn("ENCR:AES-CBC(256)", suites[0]["proposals"])

    def test_no_response_returns_empty(self):
        """If server doesn't respond, empty list."""
        config = VpnAnalysisConfig(timeout_seconds=1.0, enumerate_suites=True)

        with patch("discovery_module.vpn_analysis._udp_exchange", return_value=None):
            suites = _ikev2_enumerate_suites("10.0.0.1", 500, config, "ike")

        self.assertEqual(suites, [])

    def test_natt_adds_prefix(self):
        """For ike-natt service, 4-byte non-ESP marker should be prepended."""
        config = VpnAnalysisConfig(timeout_seconds=1.0, enumerate_suites=True)
        sent_payloads = []

        def capture_udp(host, port, payload, timeout):
            sent_payloads.append(payload)
            return None  # no response

        with patch("discovery_module.vpn_analysis._udp_exchange", side_effect=capture_udp):
            _ikev2_enumerate_suites("10.0.0.1", 4500, config, "ike-natt")

        self.assertTrue(len(sent_payloads) > 0)
        # First 4 bytes should be non-ESP marker
        self.assertEqual(sent_payloads[0][:4], b"\x00\x00\x00\x00")


if __name__ == "__main__":
    unittest.main()
