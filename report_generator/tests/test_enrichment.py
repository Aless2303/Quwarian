"""Comprehensive tests for report_generator.enrichment.

Tests cover:
  - resolve_service_name(): IANA well-known ports, nmap fallback, intelligent fallback
  - resolve_algorithm_role(): all service_type × kb_type combinations, unknown combos
  - generate_contextual_advice(): per-service advice with KB text, fallback inference
  - format_cert_expiry_warning(): expired, near-expiry, comfortable
  - format_cert_summary(): full cert details, partial, empty
  - enrich_finding(): full integration with nmap + cert data
"""

from __future__ import annotations

import os
import sys
from typing import Any, Dict, Optional

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from report_generator.enrichment import (
    NMAP_SERVICE_LABELS,
    WELL_KNOWN_SERVICES,
    _ALGORITHM_CONTEXT,
    _SERVICE_NAME_REMEDIATION,
    _SERVICE_REMEDIATION,
    _ROLE_TEMPLATES,
    enrich_finding,
    format_cert_expiry_warning,
    format_cert_summary,
    generate_contextual_advice,
    resolve_algorithm_role,
    resolve_service_name,
)


# ═══════════════════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _base_finding(**overrides: Any) -> Dict[str, Any]:
    """Build a minimal finding dict."""
    data: Dict[str, Any] = {
        "canonical_name": "AES-256",
        "ip_address": "10.0.0.1",
        "port": 443,
        "protocol": "tcp",
        "service_type": "tls",
        "kb_type": "symmetric",
        "kb_attack": None,
        "advice": "Upgrade to AES-256.",
        "in_kb": True,
    }
    data.update(overrides)
    return data


# ═══════════════════════════════════════════════════════════════════════════════
#  § 1  resolve_service_name()
# ═══════════════════════════════════════════════════════════════════════════════

class TestResolveServiceName:
    """Test 3-tier service name resolution."""

    # ── Tier 1: static IANA well-known port map ──────────────────────────

    def test_ssh_22(self):
        assert resolve_service_name(22, "tcp", "ssh") == "SSH"

    def test_https_443(self):
        assert resolve_service_name(443, "tcp", "tls") == "HTTPS"

    def test_smtp_25(self):
        assert resolve_service_name(25, "tcp", "starttls") == "SMTP"

    def test_smtps_465(self):
        assert resolve_service_name(465, "tcp", "tls") == "SMTPS (Implicit TLS)"

    def test_imap_993(self):
        assert resolve_service_name(993, "tcp", "tls") == "IMAPS"

    def test_ldaps_636(self):
        assert resolve_service_name(636, "tcp", "tls") == "LDAPS"

    def test_postgres_5432(self):
        assert resolve_service_name(5432, "tcp", "db_crypto") == "PostgreSQL"

    def test_mysql_3306(self):
        assert resolve_service_name(3306, "tcp", "db_crypto") == "MySQL / MariaDB"

    def test_redis_6379(self):
        assert resolve_service_name(6379, "tcp", "db_crypto") == "Redis"

    def test_rdp_3389(self):
        assert resolve_service_name(3389, "tcp", "tls") == "RDP (Remote Desktop)"

    def test_mqtt_1883(self):
        assert resolve_service_name(1883, "tcp", "mqtt") == "MQTT"

    def test_mqtt_tls_8883(self):
        assert resolve_service_name(8883, "tcp", "mqtt") == "MQTT-TLS"

    def test_dot_853(self):
        assert resolve_service_name(853, "tcp", "tls") == "DNS-over-TLS (DoT)"

    def test_ike_500(self):
        assert resolve_service_name(500, "udp", "vpn") == "IKE (IPsec)"

    def test_wireguard_51820(self):
        assert resolve_service_name(51820, "udp", "vpn") == "WireGuard"

    def test_kubernetes_6443(self):
        assert resolve_service_name(6443, "tcp", "tls") == "Kubernetes API"

    def test_modbus_502(self):
        assert resolve_service_name(502, "tcp", "other") == "Modbus"

    def test_opcua_4840(self):
        assert resolve_service_name(4840, "tcp", "tls") == "OPC UA"

    def test_sip_tls_5061(self):
        assert resolve_service_name(5061, "tcp", "tls") == "SIP TLS"

    def test_xmpp_client_tls_5223(self):
        assert resolve_service_name(5223, "tcp", "tls") == "XMPP Client TLS"

    def test_protocol_defaults_to_tcp(self):
        """When protocol is None, default to tcp."""
        assert resolve_service_name(22, None, "ssh") == "SSH"

    # ── Tier 2: nmap service name fallback ────────────────────────────────

    def test_nmap_ssh(self):
        result = resolve_service_name(
            12345, "tcp", "ssh", nmap_service="ssh"
        )
        assert result == "SSH"

    def test_nmap_http_with_product(self):
        result = resolve_service_name(
            12345, "tcp", "tls", nmap_service="http", nmap_product="Apache"
        )
        assert result == "HTTP (Apache)"

    def test_nmap_ssl_tunnel_http(self):
        result = resolve_service_name(
            12345, "tcp", "tls",
            nmap_service="http", nmap_tunnel="ssl",
        )
        assert result == "HTTPS"

    def test_nmap_unknown_service(self):
        """Unknown nmap service names → title-cased."""
        result = resolve_service_name(
            12345, "tcp", "other", nmap_service="my-custom-svc"
        )
        assert result == "My Custom Svc"

    def test_nmap_unknown_service_with_product(self):
        result = resolve_service_name(
            12345, "tcp", "other",
            nmap_service="my-custom-svc", nmap_product="CustomApp",
        )
        assert result == "My Custom Svc (CustomApp)"

    def test_nmap_not_used_when_port_in_static_map(self):
        """Static map has priority over nmap."""
        result = resolve_service_name(
            22, "tcp", "ssh", nmap_service="dropbear"
        )
        # Port 22/tcp is in static map → "SSH", nmap is ignored
        assert result == "SSH"

    # ── Tier 3: intelligent fallback ─────────────────────────────────────

    def test_fallback_ssh_unknown_port(self):
        result = resolve_service_name(2222, "tcp", "ssh")
        # Port 2222 IS in the static map as "SSH (alt)"
        assert result == "SSH (alt)"

    def test_fallback_tls_unknown_port(self):
        result = resolve_service_name(54321, "tcp", "tls")
        assert result == "TLS (port 54321/tcp)"

    def test_fallback_starttls_unknown_port(self):
        result = resolve_service_name(54321, "tcp", "starttls")
        assert result == "STARTTLS (port 54321/tcp)"

    def test_fallback_vpn_unknown_port(self):
        result = resolve_service_name(54321, "udp", "vpn")
        assert result == "VPN (port 54321/udp)"

    def test_fallback_no_port(self):
        result = resolve_service_name(None, None, "tls")
        assert result == "TLS"

    def test_fallback_unknown_service_type(self):
        result = resolve_service_name(54321, "tcp", "magic_svc")
        assert result == "MAGIC_SVC (port 54321/tcp)"


# ═══════════════════════════════════════════════════════════════════════════════
#  § 2  resolve_algorithm_role()
# ═══════════════════════════════════════════════════════════════════════════════

class TestResolveAlgorithmRole:
    """Test contextual algorithm role resolution."""

    def test_ssh_hash(self):
        role = resolve_algorithm_role(
            "SHA-256", "hash", "ssh", "SSH", port=22, protocol="tcp"
        )
        assert "Hash function in SSH key exchange" in role
        assert "SSH · 22/tcp" in role

    def test_tls_symmetric(self):
        role = resolve_algorithm_role(
            "AES-128-CBC", "symmetric", "tls", "HTTPS", port=443, protocol="tcp"
        )
        assert "Symmetric cipher in TLS handshake" in role
        assert "HTTPS · 443/tcp" in role

    def test_certificate_hash(self):
        role = resolve_algorithm_role(
            "SHA-1", "hash", "certificate", "DoT", port=853, protocol="tcp"
        )
        assert "Hash in X.509 certificate signature" in role
        assert "DoT · 853/tcp" in role

    def test_vpn_asymmetric(self):
        role = resolve_algorithm_role(
            "DH-2048", "asymmetric", "vpn", "IKE (IPsec)",
        )
        assert "Diffie-Hellman group for IKE key exchange" in role
        assert "IKE (IPsec)" in role

    def test_db_crypto_aead(self):
        role = resolve_algorithm_role(
            "AES-256-GCM", "AEAD", "db_crypto", "PostgreSQL", port=5432, protocol="tcp"
        )
        assert "AEAD cipher for database TLS" in role
        assert "PostgreSQL · 5432/tcp" in role

    def test_starttls_mac(self):
        role = resolve_algorithm_role(
            "HMAC-SHA1", "MAC", "starttls", "SMTP Submission", port=587, protocol="tcp"
        )
        assert "MAC in STARTTLS cipher suite" in role
        assert "SMTP Submission · 587/tcp" in role

    def test_mqtt_protocol(self):
        role = resolve_algorithm_role(
            "TLSv1.2", "protocol", "mqtt", "MQTT-TLS", port=8883, protocol="tcp"
        )
        assert "TLS protocol version for MQTT" in role
        assert "MQTT-TLS · 8883/tcp" in role

    def test_quic_hash(self):
        role = resolve_algorithm_role(
            "SHA-384", "hash", "quic", "QUIC / HTTP/3", port=443, protocol="udp"
        )
        assert "Hash in QUIC TLS handshake" in role
        assert "QUIC / HTTP/3 · 443/udp" in role

    def test_ssh_configuration(self):
        role = resolve_algorithm_role(
            "compression_enabled", "configuration", "ssh", "SSH", port=22, protocol="tcp"
        )
        assert "SSH configuration" in role

    def test_other_symmetric(self):
        role = resolve_algorithm_role(
            "3DES", "symmetric", "other", "Service (port 9999/tcp)",
            port=9999, protocol="tcp",
        )
        assert "Symmetric cipher" in role

    def test_unknown_service_type_and_tip(self):
        """Unknown combos fall back to generic description."""
        role = resolve_algorithm_role(
            "CustomAlgo", "custom_tip", "custom_svc", "Custom Service",
            port=1234, protocol="tcp",
        )
        assert "Custom_tip algorithm" in role or "custom_tip" in role.lower()

    def test_no_kb_type(self):
        """When kb_type is None, use generic fallback."""
        role = resolve_algorithm_role(
            "UnknownAlgo", None, "tls", "HTTPS", port=443, protocol="tcp"
        )
        assert "Cryptographic primitive" in role

    def test_empty_kb_type(self):
        role = resolve_algorithm_role(
            "UnknownAlgo", "", "tls", "HTTPS", port=443, protocol="tcp"
        )
        assert "Cryptographic primitive" in role

    def test_no_port(self):
        """When port is None, port_str is empty."""
        role = resolve_algorithm_role(
            "SHA-256", "hash", "ssh", "SSH",
        )
        assert "Hash function in SSH key exchange" in role
        # port_str should be empty, so the template fills in (SSH · )
        # The template is: "Hash function in SSH key exchange ({svc} · {port_str})"
        # → "Hash function in SSH key exchange (SSH · )"
        assert "SSH" in role

    # ── SSH KEX vs Host Key differentiation ──────────────────────────────

    def test_ssh_kex_dh_1024(self):
        """DH-1024 is a key exchange algorithm, not a host key."""
        role = resolve_algorithm_role(
            "DH-1024", "asymmetric", "ssh", "SSH", port=22, protocol="tcp"
        )
        assert "Key exchange algorithm" in role
        assert "Host key" not in role
        assert "SSH · 22/tcp" in role

    def test_ssh_kex_dh_2048(self):
        """DH-2048 is a key exchange algorithm."""
        role = resolve_algorithm_role(
            "DH-2048", "asymmetric", "ssh", "SSH", port=22, protocol="tcp"
        )
        assert "Key exchange algorithm" in role
        assert "Host key" not in role

    def test_ssh_kex_ecdh_p256(self):
        """ECDH-P256 is a key exchange algorithm, not a host key."""
        role = resolve_algorithm_role(
            "ECDH-P256", "asymmetric", "ssh", "SSH", port=22, protocol="tcp"
        )
        assert "Key exchange algorithm" in role
        assert "Host key" not in role

    def test_ssh_kex_curve25519(self):
        """Curve25519-SHA256 is a key exchange algorithm."""
        role = resolve_algorithm_role(
            "Curve25519-SHA256", "asymmetric", "ssh", "SSH", port=22, protocol="tcp"
        )
        assert "Key exchange algorithm" in role

    def test_ssh_kex_x25519(self):
        """X25519 is a key exchange algorithm."""
        role = resolve_algorithm_role(
            "X25519", "asymmetric", "ssh", "SSH", port=22, protocol="tcp"
        )
        assert "Key exchange algorithm" in role

    def test_ssh_kex_sntrup(self):
        """sntrup761x25519 is a post-quantum key exchange algorithm."""
        role = resolve_algorithm_role(
            "sntrup761x25519-sha512@openssh.com", "asymmetric", "ssh", "SSH",
            port=22, protocol="tcp",
        )
        assert "Key exchange algorithm" in role

    def test_ssh_kex_diffie_hellman(self):
        """diffie-hellman-group14-sha256 is a key exchange algorithm."""
        role = resolve_algorithm_role(
            "diffie-hellman-group14-sha256", "asymmetric", "ssh", "SSH",
            port=22, protocol="tcp",
        )
        assert "Key exchange algorithm" in role

    def test_ssh_hostkey_ecdsa(self):
        """ECDSA-P256 is a host key algorithm, NOT key exchange."""
        role = resolve_algorithm_role(
            "ECDSA-P256", "asymmetric", "ssh", "SSH", port=22, protocol="tcp"
        )
        assert "Host key" in role
        assert "Key exchange" not in role

    def test_ssh_hostkey_ed25519(self):
        """Ed25519 is a host key algorithm."""
        role = resolve_algorithm_role(
            "Ed25519", "asymmetric", "ssh", "SSH", port=22, protocol="tcp"
        )
        assert "Host key" in role

    def test_ssh_hostkey_rsa(self):
        """RSA-2048 is a host key algorithm."""
        role = resolve_algorithm_role(
            "RSA-2048", "asymmetric", "ssh", "SSH", port=22, protocol="tcp"
        )
        assert "Host key" in role

    def test_ssh_hostkey_dsa(self):
        """DSA-1024 is a host key algorithm (not KEX despite being weak)."""
        role = resolve_algorithm_role(
            "DSA-1024", "asymmetric", "ssh", "SSH", port=22, protocol="tcp"
        )
        assert "Host key" in role

    def test_ssh_non_asymmetric_unaffected(self):
        """KEX detection only applies to type='asymmetric'; hash types are unaffected."""
        role = resolve_algorithm_role(
            "DH-1024", "hash", "ssh", "SSH", port=22, protocol="tcp"
        )
        assert "Hash function" in role
        assert "Key exchange" not in role

    def test_non_ssh_asymmetric_unaffected(self):
        """KEX detection only applies to service_type='ssh'; VPN is unaffected."""
        role = resolve_algorithm_role(
            "DH-1024", "asymmetric", "vpn", "IKE (IPsec)",
            port=500, protocol="udp",
        )
        assert "Diffie-Hellman group" in role


# ═══════════════════════════════════════════════════════════════════════════════
#  § 3  generate_contextual_advice()
# ═══════════════════════════════════════════════════════════════════════════════

class TestGenerateContextualAdvice:
    """Test service-specific contextual advice generation."""

    def test_ssh_advice(self):
        advice = generate_contextual_advice(
            "DH-1024", "Upgrade to DH-3072 or ECDH.", "ssh", "SSH",
            "Host key / authentication algorithm (SSH · 22/tcp)",
        )
        assert "Upgrade to DH-3072" in advice
        assert "sshd_config" in advice

    def test_tls_advice(self):
        advice = generate_contextual_advice(
            "AES-128-CBC", "Upgrade to AES-256-GCM.", "tls", "HTTPS",
            "Symmetric cipher in TLS (HTTPS · 443/tcp)",
        )
        assert "Upgrade to AES-256-GCM" in advice
        assert "ssl_config.mozilla" in advice or "Mozilla" in advice

    def test_starttls_advice(self):
        advice = generate_contextual_advice(
            "RC4", "Disable RC4.", "starttls", "SMTP Submission",
            "Symmetric cipher via STARTTLS (SMTP Submission · 587/tcp)",
        )
        assert "Disable RC4" in advice
        assert "Postfix" in advice

    def test_certificate_advice(self):
        advice = generate_contextual_advice(
            "SHA-1", "Migrate to SHA-256.", "certificate", "HTTPS",
            "Hash in X.509 certificate signature (HTTPS · 443/tcp)",
        )
        assert "Migrate to SHA-256" in advice
        assert "openssl" in advice.lower()

    def test_db_crypto_advice(self):
        advice = generate_contextual_advice(
            "3DES", "Remove 3DES.", "db_crypto", "PostgreSQL",
            "Symmetric cipher for database TLS (PostgreSQL · 5432/tcp)",
        )
        assert "Remove 3DES" in advice
        assert "postgresql" in advice.lower()

    def test_vpn_advice(self):
        advice = generate_contextual_advice(
            "DH-1024", "Use DH group 15+.", "vpn", "IKE (IPsec)",
            "Diffie-Hellman group for IKE (IKE (IPsec))",
        )
        assert "Use DH group 15+" in advice
        assert "StrongSwan" in advice or "strongswan" in advice.lower()

    def test_mqtt_advice(self):
        advice = generate_contextual_advice(
            "TLSv1.0", "Disable TLSv1.0.", "mqtt", "MQTT-TLS",
            "TLS protocol version for MQTT (MQTT-TLS · 8883/tcp)",
        )
        assert "Disable TLSv1.0" in advice
        assert "mosquitto" in advice.lower() or "Mosquitto" in advice

    def test_quic_advice(self):
        advice = generate_contextual_advice(
            "TLSv1.2", "Use TLS 1.3.", "quic", "QUIC / HTTP/3",
            "QUIC transport protocol version",
        )
        assert "Use TLS 1.3" in advice
        assert "TLS 1.3" in advice

    def test_other_advice(self):
        advice = generate_contextual_advice(
            "RC4", "Disable RC4.", "other", "Custom Service",
            "Symmetric cipher (Custom Service · 9999/tcp)",
        )
        assert "Disable RC4" in advice
        assert "deprecated protocols" in advice.lower() or "modern cipher suites" in advice.lower()

    def test_no_kb_advice(self):
        """When KB advice is None, still produce service guidance."""
        advice = generate_contextual_advice(
            "AES-256", None, "ssh", "SSH",
            "Symmetric cipher for SSH traffic (SSH · 22/tcp)",
        )
        assert "sshd_config" in advice

    def test_plaintext_algo_context(self):
        """Special algorithm names like 'no_encryption' get extra context."""
        advice = generate_contextual_advice(
            "no_encryption", "Enable TLS.", "tls", "HTTP",
            "Protocol version (HTTP · 80/tcp)",
        )
        assert "CRITICAL" in advice
        assert "plaintext" in advice.lower()

    def test_inferred_ssh_from_service_name(self):
        """When service_type is unknown but service_name contains 'ssh'."""
        advice = generate_contextual_advice(
            "AES-128", "Upgrade.", "unknown_type", "SSH (alt)",
            "Symmetric cipher (SSH (alt) · 2222/tcp)",
        )
        assert "sshd_config" in advice

    def test_inferred_db_from_service_name(self):
        """When service_type is unknown but service_name contains a DB keyword."""
        advice = generate_contextual_advice(
            "AES-128", "Upgrade.", "unknown_type", "PostgreSQL",
            "Symmetric cipher (PostgreSQL · 5432/tcp)",
        )
        assert "postgresql" in advice.lower()

    def test_no_advice_at_all(self):
        """When both KB advice and service remediation are empty."""
        advice = generate_contextual_advice(
            "CustomAlgo", None, "some_unknown_type", "Unknown Service",
            "Cryptographic primitive (Unknown Service)",
        )
        # Should still produce *something*
        assert len(advice) > 0
        assert "Unknown Service" in advice or "modern" in advice.lower()

    # ── Service-name remediation overrides ────────────────────────────────

    def test_ldaps_gets_slapd_not_nginx(self):
        """LDAPS should recommend slapd.conf, not Nginx/Apache."""
        advice = generate_contextual_advice(
            "AES-128-CBC", "Upgrade cipher.", "tls", "LDAPS",
            "Symmetric cipher in TLS (LDAPS · 636/tcp)",
        )
        assert "slapd" in advice.lower() or "olcTLSCipherSuite" in advice
        assert "Nginx" not in advice
        assert "Apache" not in advice

    def test_rdp_gets_group_policy_not_nginx(self):
        """RDP should recommend Group Policy/SCHANNEL, not Nginx/Apache."""
        advice = generate_contextual_advice(
            "RC4", "Disable RC4.", "tls", "RDP (Remote Desktop)",
            "Symmetric cipher in TLS (RDP · 3389/tcp)",
        )
        assert "Group Policy" in advice or "SCHANNEL" in advice
        assert "Nginx" not in advice

    def test_kubernetes_gets_kube_apiserver(self):
        """Kubernetes API should recommend --tls-cipher-suites."""
        advice = generate_contextual_advice(
            "TLSv1.0", "Disable TLS 1.0.", "tls", "Kubernetes API",
            "Protocol version (Kubernetes API · 6443/tcp)",
        )
        assert "kube-apiserver" in advice or "tls-cipher-suites" in advice
        assert "Nginx" not in advice

    def test_docker_gets_daemon_json(self):
        """Docker TLS should recommend daemon.json config."""
        advice = generate_contextual_advice(
            "TLSv1.0", "Upgrade.", "tls", "Docker Registry TLS",
            "Protocol version (Docker Registry · 5000/tcp)",
        )
        assert "daemon.json" in advice or "dockerd" in advice
        assert "Nginx" not in advice

    def test_sip_gets_asterisk(self):
        """SIP TLS should recommend Asterisk/Kamailio/FreeSWITCH, not Nginx."""
        advice = generate_contextual_advice(
            "3DES", "Disable 3DES.", "tls", "SIP TLS",
            "Symmetric cipher in TLS (SIP TLS · 5061/tcp)",
        )
        assert "Asterisk" in advice or "Kamailio" in advice or "FreeSWITCH" in advice
        assert "Nginx" not in advice

    def test_snmp_gets_snmpv3_not_tls(self):
        """SNMP should recommend SNMPv3 with USM, not TLS/SSL."""
        advice = generate_contextual_advice(
            "no_encryption", "Enable encryption.", "other", "SNMP",
            "Protocol version (SNMP · 161/udp)",
        )
        assert "SNMPv3" in advice
        assert "authPriv" in advice.lower() or "USM" in advice
        assert "Nginx" not in advice
        assert "Apache" not in advice

    def test_smtps_gets_postfix_not_nginx(self):
        """SMTPS should recommend Postfix/Dovecot, not Nginx/Apache."""
        advice = generate_contextual_advice(
            "TLSv1.0", "Disable TLSv1.0.", "tls", "SMTPS",
            "Protocol version (SMTPS · 465/tcp)",
        )
        assert "Postfix" in advice or "Dovecot" in advice or "Exim" in advice
        assert "Nginx" not in advice
        assert "Apache" not in advice

    def test_imap_gets_dovecot_not_nginx(self):
        """IMAP should recommend Dovecot/Postfix, not Nginx/Apache."""
        advice = generate_contextual_advice(
            "RC4", "Disable RC4.", "tls", "IMAPS",
            "Symmetric cipher in TLS (IMAPS · 993/tcp)",
        )
        assert "Dovecot" in advice or "Postfix" in advice
        assert "Nginx" not in advice

    def test_pop3_gets_dovecot(self):
        """POP3 should recommend Dovecot, not web server config."""
        advice = generate_contextual_advice(
            "3DES", "Remove 3DES.", "tls", "POP3S",
            "Symmetric cipher in TLS (POP3S · 995/tcp)",
        )
        assert "Dovecot" in advice or "Postfix" in advice
        assert "Nginx" not in advice

    def test_service_name_override_takes_priority_over_service_type(self):
        """Service-name override should win over service_type lookup."""
        # LDAPS has service_type="tls" → would normally get Nginx/Apache.
        # But service_name "LDAPS" matches "ldap" keyword → OpenLDAP advice.
        advice = generate_contextual_advice(
            "SHA-1", "Upgrade hash.", "tls", "LDAPS",
            "Hash in TLS handshake (LDAPS · 636/tcp)",
        )
        assert "slapd" in advice.lower() or "olcTLS" in advice
        assert "Mozilla" not in advice

    # ── Algorithm-specific context tests ──────────────────────────────────

    def test_dh_1024_context(self):
        """DH-1024 should include Logjam attack context."""
        advice = generate_contextual_advice(
            "DH-1024", "Upgrade DH parameters.", "ssh", "SSH",
            "Key exchange algorithm (SSH · 22/tcp)",
        )
        assert "Logjam" in advice
        assert "CRITICAL" in advice

    def test_rc4_context(self):
        """RC4 should include RFC 7465 prohibition context."""
        advice = generate_contextual_advice(
            "RC4", "Disable RC4.", "tls", "HTTPS",
            "Symmetric cipher in TLS (HTTPS · 443/tcp)",
        )
        assert "RFC 7465" in advice
        assert "CRITICAL" in advice

    def test_3des_context(self):
        """3DES should include Sweet32 attack context."""
        advice = generate_contextual_advice(
            "3DES", "Remove 3DES.", "tls", "HTTPS",
            "Symmetric cipher in TLS (HTTPS · 443/tcp)",
        )
        assert "Sweet32" in advice

    def test_md5_context(self):
        """MD5 should include collision attack context."""
        advice = generate_contextual_advice(
            "MD5", "Upgrade to SHA-256.", "certificate", "HTTPS",
            "Hash in X.509 certificate (HTTPS · 443/tcp)",
        )
        assert "CRITICAL" in advice
        assert "collision" in advice.lower()

    def test_sha1_context(self):
        """SHA-1 should include SHAttered attack context."""
        advice = generate_contextual_advice(
            "SHA-1", "Migrate to SHA-256.", "certificate", "HTTPS",
            "Hash in X.509 certificate (HTTPS · 443/tcp)",
        )
        assert "SHAttered" in advice

    def test_rsa_1024_context(self):
        """RSA-1024 should include CRITICAL deprecation context."""
        advice = generate_contextual_advice(
            "RSA-1024", "Upgrade to RSA-3072+.", "ssh", "SSH",
            "Host key / authentication algorithm (SSH · 22/tcp)",
        )
        assert "CRITICAL" in advice
        assert "factoring" in advice.lower()

    def test_dsa_1024_context(self):
        """DSA-1024 should include NIST deprecation context."""
        advice = generate_contextual_advice(
            "DSA-1024", "Replace with Ed25519.", "ssh", "SSH",
            "Host key / authentication algorithm (SSH · 22/tcp)",
        )
        assert "CRITICAL" in advice
        assert "NIST" in advice

    def test_dh_2048_context(self):
        """DH-2048 should include post-quantum note (not CRITICAL)."""
        advice = generate_contextual_advice(
            "DH-2048", "Consider ECDH.", "ssh", "SSH",
            "Key exchange algorithm (SSH · 22/tcp)",
        )
        assert "post-quantum" in advice.lower() or "Shor" in advice
        assert "CRITICAL" not in advice

    def test_unknown_algo_no_extra_context(self):
        """Algorithms not in _ALGORITHM_CONTEXT shouldn't get extra context."""
        advice = generate_contextual_advice(
            "AES-256-GCM", "Strong cipher.", "tls", "HTTPS",
            "AEAD cipher in TLS (HTTPS · 443/tcp)",
        )
        assert "CRITICAL" not in advice
        assert "Logjam" not in advice


# ═══════════════════════════════════════════════════════════════════════════════
#  § 4  format_cert_expiry_warning()
# ═══════════════════════════════════════════════════════════════════════════════

class TestFormatCertExpiryWarning:
    def test_expired_flag(self):
        result = format_cert_expiry_warning(None, True)
        assert result == "❌ EXPIRED"

    def test_expired_negative_days(self):
        result = format_cert_expiry_warning(-5, False)
        assert result == "❌ EXPIRED"

    def test_zero_days(self):
        result = format_cert_expiry_warning(0, False)
        assert result == "❌ EXPIRED"

    def test_1_day(self):
        result = format_cert_expiry_warning(1, False)
        assert "🔴" in result
        assert "1 day" in result
        assert "days" not in result  # singular

    def test_7_days(self):
        result = format_cert_expiry_warning(7, False)
        assert "🔴" in result
        assert "7 day" in result

    def test_15_days(self):
        result = format_cert_expiry_warning(15, False)
        assert "🟠" in result
        assert "15 days" in result

    def test_30_days(self):
        result = format_cert_expiry_warning(30, False)
        assert "🟠" in result
        assert "30 days" in result

    def test_60_days(self):
        result = format_cert_expiry_warning(60, False)
        assert "🟡" in result
        assert "60 days" in result

    def test_90_days(self):
        result = format_cert_expiry_warning(90, False)
        assert "🟡" in result
        assert "90 days" in result

    def test_91_days_no_warning(self):
        result = format_cert_expiry_warning(91, False)
        assert result is None

    def test_365_days_no_warning(self):
        result = format_cert_expiry_warning(365, False)
        assert result is None

    def test_none_days_not_expired(self):
        result = format_cert_expiry_warning(None, False)
        assert result is None

    def test_none_both(self):
        result = format_cert_expiry_warning(None, None)
        assert result is None


# ═══════════════════════════════════════════════════════════════════════════════
#  § 5  format_cert_summary()
# ═══════════════════════════════════════════════════════════════════════════════

class TestFormatCertSummary:
    def test_full_details(self):
        summary = format_cert_summary(
            subject="CN=mail.example.com",
            issuer="CN=Let's Encrypt Authority X3",
            not_after="2025-08-15",
            days_to_expiry=23,
            is_expired=False,
            is_self_signed=False,
        )
        assert "mail.example.com" in summary
        assert "Let's Encrypt" in summary
        assert "2025-08-15" in summary
        assert "🟠" in summary  # 23 days → 🟠

    def test_self_signed(self):
        summary = format_cert_summary(
            subject="CN=localhost",
            issuer="CN=localhost",
            not_after="2030-01-01",
            days_to_expiry=1800,
            is_expired=False,
            is_self_signed=True,
        )
        assert "Self-signed" in summary

    def test_expired(self):
        summary = format_cert_summary(
            subject="CN=old.example.com",
            issuer="CN=Expired CA",
            not_after="2020-01-01",
            days_to_expiry=-500,
            is_expired=True,
            is_self_signed=False,
        )
        assert "EXPIRED" in summary

    def test_empty(self):
        summary = format_cert_summary(None, None, None, None, None, None)
        assert summary == ""

    def test_partial_subject_only(self):
        summary = format_cert_summary(
            subject="CN=test.com",
            issuer=None, not_after=None,
            days_to_expiry=None, is_expired=None, is_self_signed=None,
        )
        assert "test.com" in summary
        assert "Issuer" not in summary


# ═══════════════════════════════════════════════════════════════════════════════
#  § 6  enrich_finding()  — integration
# ═══════════════════════════════════════════════════════════════════════════════

class TestEnrichFinding:
    """Test the main enrich_finding() entry point."""

    def test_basic_enrichment(self):
        finding = _base_finding()
        result = enrich_finding(finding)
        assert result["service_name"] == "HTTPS"
        assert "algorithm_role" in result
        assert "contextual_advice" in result
        assert result["cert_summary"] is None  # not a certificate finding

    def test_enrichment_with_nmap(self):
        finding = _base_finding(port=12345)
        nmap_services = {
            ("10.0.0.1", 12345, "tcp"): {
                "service_name": "http",
                "service_product": "Apache",
                "service_tunnel": None,
            }
        }
        result = enrich_finding(finding, nmap_services=nmap_services)
        assert result["service_name"] == "HTTP (Apache)"

    def test_enrichment_with_nmap_ssl_tunnel(self):
        finding = _base_finding(port=12345)
        nmap_services = {
            ("10.0.0.1", 12345, "tcp"): {
                "service_name": "http",
                "service_product": None,
                "service_tunnel": "ssl",
            }
        }
        result = enrich_finding(finding, nmap_services=nmap_services)
        assert result["service_name"] == "HTTPS"

    def test_enrichment_with_cert_details(self):
        finding = _base_finding(service_type="certificate", kb_type="hash")
        cert_details = {
            ("10.0.0.1", 443): {
                "subject": "CN=example.com",
                "issuer": "CN=Let's Encrypt",
                "not_after": "2025-06-01",
                "days_to_expiry": 10,
                "is_expired": False,
                "is_self_signed": False,
            }
        }
        result = enrich_finding(finding, cert_details=cert_details)
        assert result["cert_subject"] == "CN=example.com"
        assert result["cert_issuer"] == "CN=Let's Encrypt"
        assert result["cert_days_to_expiry"] == 10
        assert "Expires in 10 days" in result["cert_expiry_warning"]
        assert "example.com" in result["cert_summary"]

    def test_no_cert_for_non_certificate_service(self):
        """Cert details should not be populated for non-certificate findings."""
        finding = _base_finding(service_type="tls")
        cert_details = {
            ("10.0.0.1", 443): {
                "subject": "CN=example.com",
                "issuer": "CN=Let's Encrypt",
                "not_after": "2025-06-01",
                "days_to_expiry": 10,
                "is_expired": False,
                "is_self_signed": False,
            }
        }
        result = enrich_finding(finding, cert_details=cert_details)
        assert result["cert_subject"] is None

    def test_mutates_input_dict(self):
        """enrich_finding() modifies the input dict in-place and returns it."""
        finding = _base_finding()
        result = enrich_finding(finding)
        assert result is finding
        assert "service_name" in finding

    def test_enrichment_ssh(self):
        finding = _base_finding(port=22, service_type="ssh", kb_type="asymmetric")
        result = enrich_finding(finding)
        assert result["service_name"] == "SSH"
        assert "Host key" in result["algorithm_role"]
        assert "sshd_config" in result["contextual_advice"]

    def test_enrichment_ssh_kex_dh(self):
        """DH-1024 via enrich_finding() → 'Key exchange algorithm', not 'Host key'."""
        finding = _base_finding(
            canonical_name="DH-1024", port=22, service_type="ssh", kb_type="asymmetric"
        )
        result = enrich_finding(finding)
        assert "Key exchange algorithm" in result["algorithm_role"]
        assert "Host key" not in result["algorithm_role"]
        assert "Logjam" in result["contextual_advice"]

    def test_enrichment_ssh_kex_ecdh(self):
        """ECDH-P256 via enrich_finding() → 'Key exchange algorithm'."""
        finding = _base_finding(
            canonical_name="ECDH-P256", port=22, service_type="ssh", kb_type="asymmetric"
        )
        result = enrich_finding(finding)
        assert "Key exchange algorithm" in result["algorithm_role"]
        assert "Host key" not in result["algorithm_role"]

    def test_enrichment_ssh_hostkey_ed25519(self):
        """Ed25519 via enrich_finding() → 'Host key / authentication'."""
        finding = _base_finding(
            canonical_name="Ed25519", port=22, service_type="ssh", kb_type="asymmetric"
        )
        result = enrich_finding(finding)
        assert "Host key" in result["algorithm_role"]
        assert "Key exchange" not in result["algorithm_role"]

    def test_enrichment_starttls_smtp(self):
        finding = _base_finding(port=587, service_type="starttls", kb_type="hash")
        result = enrich_finding(finding)
        assert result["service_name"] == "SMTP Submission (STARTTLS)"
        assert "Hash in STARTTLS cipher suite" in result["algorithm_role"]
        assert "Postfix" in result["contextual_advice"]

    def test_enrichment_vpn(self):
        finding = _base_finding(port=500, protocol="udp", service_type="vpn", kb_type="symmetric")
        result = enrich_finding(finding)
        assert result["service_name"] == "IKE (IPsec)"
        assert "Symmetric cipher for IKE/IPsec tunnel" in result["algorithm_role"]

    def test_enrichment_db_crypto_postgres(self):
        finding = _base_finding(port=5432, service_type="db_crypto", kb_type="AEAD")
        result = enrich_finding(finding)
        assert result["service_name"] == "PostgreSQL"
        assert "AEAD cipher for database TLS" in result["algorithm_role"]
        assert "postgresql" in result["contextual_advice"].lower()

    def test_enrichment_no_nmap_no_certs(self):
        """Works with None for both optional dicts."""
        finding = _base_finding()
        result = enrich_finding(finding, nmap_services=None, cert_details=None)
        assert result["service_name"] == "HTTPS"

    def test_enrichment_no_port(self):
        """Finding with no port → fallback service name without port suffix."""
        finding = _base_finding(port=None, protocol=None)
        result = enrich_finding(finding)
        assert result["service_name"] == "TLS"

    def test_cert_expired(self):
        finding = _base_finding(service_type="certificate", kb_type="hash")
        cert_details = {
            ("10.0.0.1", 443): {
                "subject": "CN=expired.com",
                "issuer": "CN=Old CA",
                "not_after": "2020-01-01",
                "days_to_expiry": -500,
                "is_expired": True,
                "is_self_signed": False,
            }
        }
        result = enrich_finding(finding, cert_details=cert_details)
        assert result["cert_is_expired"] is True
        assert "EXPIRED" in result["cert_expiry_warning"]

    def test_cert_self_signed(self):
        finding = _base_finding(service_type="certificate", kb_type="asymmetric")
        cert_details = {
            ("10.0.0.1", 443): {
                "subject": "CN=localhost",
                "issuer": "CN=localhost",
                "not_after": "2030-01-01",
                "days_to_expiry": 1800,
                "is_expired": False,
                "is_self_signed": True,
            }
        }
        result = enrich_finding(finding, cert_details=cert_details)
        assert result["cert_is_self_signed"] is True
        assert "Self-signed" in result["cert_summary"]


# ═══════════════════════════════════════════════════════════════════════════════
#  § 7  Data integrity checks
# ═══════════════════════════════════════════════════════════════════════════════

class TestDataIntegrity:
    """Verify the static data structures are consistent."""

    def test_well_known_services_has_minimum_entries(self):
        assert len(WELL_KNOWN_SERVICES) >= 150

    def test_nmap_labels_has_minimum_entries(self):
        assert len(NMAP_SERVICE_LABELS) >= 60

    def test_all_role_template_service_types_covered(self):
        """Every service_type in _ROLE_TEMPLATES has at least 3 tip entries."""
        from collections import defaultdict
        by_svc = defaultdict(list)
        for (svc, tip), _ in _ROLE_TEMPLATES.items():
            by_svc[svc].append(tip)
        for svc, tips in by_svc.items():
            assert len(tips) >= 3, f"service_type '{svc}' has only {len(tips)} role templates"

    def test_service_remediation_keys_match_role_templates(self):
        """All service_type keys in _SERVICE_REMEDIATION appear in _ROLE_TEMPLATES."""
        role_svc_types = {svc for svc, _ in _ROLE_TEMPLATES.keys()}
        for svc_key in _SERVICE_REMEDIATION:
            assert svc_key in role_svc_types, (
                f"_SERVICE_REMEDIATION key '{svc_key}' not in _ROLE_TEMPLATES"
            )

    def test_all_role_templates_have_svc_placeholder(self):
        """Every template string should contain {svc}."""
        for key, template in _ROLE_TEMPLATES.items():
            assert "{svc}" in template, (
                f"Template for {key} missing {{svc}} placeholder"
            )

    def test_well_known_services_values_non_empty(self):
        for key, label in WELL_KNOWN_SERVICES.items():
            assert label and isinstance(label, str), f"Empty label for {key}"

    def test_algorithm_context_keys_non_empty(self):
        """All _ALGORITHM_CONTEXT values should be non-empty strings."""
        for key, ctx in _ALGORITHM_CONTEXT.items():
            assert ctx and isinstance(ctx, str), f"Empty context for {key}"
            assert len(ctx) >= 20, f"Context too short for {key}"

    def test_algorithm_context_has_minimum_entries(self):
        assert len(_ALGORITHM_CONTEXT) >= 8, (
            f"Expected ≥8 entries in _ALGORITHM_CONTEXT, got {len(_ALGORITHM_CONTEXT)}"
        )

    def test_service_name_remediation_values_non_empty(self):
        """All _SERVICE_NAME_REMEDIATION values should be non-empty strings."""
        for key, remed in _SERVICE_NAME_REMEDIATION.items():
            assert remed and isinstance(remed, str), f"Empty remediation for {key}"
            assert len(remed) >= 20, f"Remediation too short for {key}"

    def test_service_name_remediation_has_minimum_entries(self):
        assert len(_SERVICE_NAME_REMEDIATION) >= 5, (
            f"Expected ≥5 entries in _SERVICE_NAME_REMEDIATION, got {len(_SERVICE_NAME_REMEDIATION)}"
        )

    def test_ssh_kex_template_exists(self):
        """The _ssh_kex internal template should exist for SSH."""
        assert ("ssh", "_ssh_kex") in _ROLE_TEMPLATES
