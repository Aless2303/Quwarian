"""Report enrichment: service resolution, algorithm roles, contextual advice.

This module provides **pure functions** that run at report-collection time to
transform generic crypto findings into context-rich, actionable report data.

Three main components:

1. :func:`resolve_service_name` — maps (port, protocol, service_type) to a
   human-readable service label like "SMTPS", "DoT", "LDAPS", etc.
2. :func:`resolve_algorithm_role` — builds a sentence describing *what* the
   algorithm is doing in context ("Hash in X.509 certificate signature (DoT · 853/tcp)").
3. :func:`generate_contextual_advice` — wraps generic KB advice with
   service-specific remediation guidance.

All mappings are IANA-standard / community-standard — nothing infrastructure-specific.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

# ═══════════════════════════════════════════════════════════════════════════════
# § 1  PORT-TO-SERVICE RESOLVER
# ═══════════════════════════════════════════════════════════════════════════════

# Comprehensive IANA + community-standard port-to-service mapping.
# Format: (port, protocol) → "Human Service Name"
# Covers well-known ports, common alternative ports, and protocol-specific
# services.  This is NOT infrastructure-specific.

WELL_KNOWN_SERVICES: Dict[Tuple[int, str], str] = {
    # ── SSH ────────────────────────────────────────────────────────────────
    (22, "tcp"):     "SSH",
    (2222, "tcp"):   "SSH (alt)",
    (2200, "tcp"):   "SSH (alt)",
    (22222, "tcp"):  "SSH (alt)",

    # ── HTTP / HTTPS ──────────────────────────────────────────────────────
    (80, "tcp"):     "HTTP",
    (443, "tcp"):    "HTTPS",
    (8080, "tcp"):   "HTTP Proxy / Alt",
    (8443, "tcp"):   "HTTPS (alt)",
    (8888, "tcp"):   "HTTP (alt)",
    (4443, "tcp"):   "HTTPS (alt)",
    (9443, "tcp"):   "HTTPS (alt)",
    (10443, "tcp"):  "HTTPS (alt)",
    (12443, "tcp"):  "HTTPS (alt)",
    (3000, "tcp"):   "HTTP Dev (Node/Rails)",
    (5000, "tcp"):   "HTTP Dev (Flask/Gunicorn)",
    (8000, "tcp"):   "HTTP Dev (Django/Python)",
    (9000, "tcp"):   "HTTP (alt/SonarQube)",
    (9090, "tcp"):   "HTTP Admin (Cockpit/Prometheus)",
    (2083, "tcp"):   "cPanel SSL",
    (2087, "tcp"):   "WHM SSL",
    (2096, "tcp"):   "Webmail SSL",

    # ── DNS ───────────────────────────────────────────────────────────────
    (53, "tcp"):     "DNS",
    (53, "udp"):     "DNS",
    (853, "tcp"):    "DNS-over-TLS (DoT)",
    (853, "udp"):    "DNS-over-QUIC (DoQ)",
    (5353, "udp"):   "mDNS",

    # ── Email ─────────────────────────────────────────────────────────────
    (25, "tcp"):     "SMTP",
    (465, "tcp"):    "SMTPS (Implicit TLS)",
    (587, "tcp"):    "SMTP Submission (STARTTLS)",
    (110, "tcp"):    "POP3",
    (995, "tcp"):    "POP3S",
    (143, "tcp"):    "IMAP",
    (993, "tcp"):    "IMAPS",
    (2525, "tcp"):   "SMTP (alt)",
    (4190, "tcp"):   "Sieve (ManageSieve)",

    # ── FTP ───────────────────────────────────────────────────────────────
    (20, "tcp"):     "FTP Data",
    (21, "tcp"):     "FTP Control",
    (989, "tcp"):    "FTPS Data",
    (990, "tcp"):    "FTPS Control",

    # ── LDAP ──────────────────────────────────────────────────────────────
    (389, "tcp"):    "LDAP",
    (636, "tcp"):    "LDAPS",
    (3268, "tcp"):   "LDAP Global Catalog",
    (3269, "tcp"):   "LDAPS Global Catalog",

    # ── Directory / Authentication ────────────────────────────────────────
    (88, "tcp"):     "Kerberos",
    (88, "udp"):     "Kerberos",
    (464, "tcp"):    "Kerberos Change/Set Password",
    (464, "udp"):    "Kerberos Change/Set Password",
    (749, "tcp"):    "Kerberos Admin",
    (1812, "udp"):   "RADIUS Authentication",
    (1813, "udp"):   "RADIUS Accounting",
    (1645, "udp"):   "RADIUS (legacy)",
    (1646, "udp"):   "RADIUS Accounting (legacy)",
    (2083, "tcp"):   "cPanel SSL",

    # ── Databases ─────────────────────────────────────────────────────────
    (3306, "tcp"):   "MySQL / MariaDB",
    (5432, "tcp"):   "PostgreSQL",
    (1433, "tcp"):   "Microsoft SQL Server",
    (1434, "udp"):   "MSSQL Browser",
    (1521, "tcp"):   "Oracle DB",
    (1830, "tcp"):   "Oracle Net8",
    (27017, "tcp"):  "MongoDB",
    (27018, "tcp"):  "MongoDB Shard",
    (27019, "tcp"):  "MongoDB Config",
    (6379, "tcp"):   "Redis",
    (6380, "tcp"):   "Redis TLS",
    (5984, "tcp"):   "CouchDB",
    (9042, "tcp"):   "Cassandra CQL",
    (9200, "tcp"):   "Elasticsearch",
    (9300, "tcp"):   "Elasticsearch Transport",
    (26257, "tcp"):  "CockroachDB",
    (28015, "tcp"):  "RethinkDB",
    (8529, "tcp"):   "ArangoDB",
    (7687, "tcp"):   "Neo4j Bolt",
    (7474, "tcp"):   "Neo4j HTTP",
    (7473, "tcp"):   "Neo4j HTTPS",
    (11211, "tcp"):  "Memcached",
    (11211, "udp"):  "Memcached",

    # ── Message Queues / Brokers ──────────────────────────────────────────
    (5672, "tcp"):   "AMQP (RabbitMQ)",
    (5671, "tcp"):   "AMQPS (RabbitMQ TLS)",
    (15672, "tcp"):  "RabbitMQ Management",
    (9092, "tcp"):   "Kafka",
    (9093, "tcp"):   "Kafka TLS",
    (4222, "tcp"):   "NATS",
    (6222, "tcp"):   "NATS Cluster",
    (8222, "tcp"):   "NATS Monitoring",
    (61613, "tcp"):  "STOMP",
    (61614, "tcp"):  "STOMP TLS",
    (1883, "tcp"):   "MQTT",
    (8883, "tcp"):   "MQTT-TLS",
    (8083, "tcp"):   "MQTT WebSocket",
    (8084, "tcp"):   "MQTT WebSocket TLS",

    # ── XMPP / Jabber ────────────────────────────────────────────────────
    (5222, "tcp"):   "XMPP Client",
    (5223, "tcp"):   "XMPP Client TLS",
    (5269, "tcp"):   "XMPP Server-to-Server",
    (5270, "tcp"):   "XMPP S2S TLS",
    (5280, "tcp"):   "XMPP BOSH / HTTP Binding",
    (5281, "tcp"):   "XMPP BOSH TLS",
    (5347, "tcp"):   "XMPP Component",

    # ── VPN / Tunneling ──────────────────────────────────────────────────
    (500, "udp"):    "IKE (IPsec)",
    (4500, "udp"):   "IKE NAT-T (IPsec)",
    (1194, "tcp"):   "OpenVPN",
    (1194, "udp"):   "OpenVPN",
    (1701, "udp"):   "L2TP",
    (1723, "tcp"):   "PPTP",
    (51820, "udp"):  "WireGuard",
    (51821, "udp"):  "WireGuard (alt)",
    (4160, "tcp"):   "Tinc VPN",
    (655, "tcp"):    "Tinc VPN",
    (655, "udp"):    "Tinc VPN",
    (443, "udp"):    "QUIC / HTTP/3",

    # ── Remote Desktop / Management ──────────────────────────────────────
    (3389, "tcp"):   "RDP (Remote Desktop)",
    (3389, "udp"):   "RDP (Remote Desktop)",
    (5900, "tcp"):   "VNC",
    (5901, "tcp"):   "VNC (display :1)",
    (5985, "tcp"):   "WinRM HTTP",
    (5986, "tcp"):   "WinRM HTTPS",
    (623, "udp"):    "IPMI / BMC",
    (161, "udp"):    "SNMP",
    (162, "udp"):    "SNMP Trap",
    (10000, "tcp"):  "Webmin",
    (10050, "tcp"):  "Zabbix Agent",
    (10051, "tcp"):  "Zabbix Server",

    # ── File Sharing ─────────────────────────────────────────────────────
    (445, "tcp"):    "SMB / CIFS",
    (139, "tcp"):    "NetBIOS / SMB",
    (137, "udp"):    "NetBIOS Name Service",
    (138, "udp"):    "NetBIOS Datagram",
    (2049, "tcp"):   "NFS",
    (2049, "udp"):   "NFS",
    (873, "tcp"):    "Rsync",
    (548, "tcp"):    "AFP (Apple Filing Protocol)",

    # ── SIP / VoIP ───────────────────────────────────────────────────────
    (5060, "tcp"):   "SIP",
    (5060, "udp"):   "SIP",
    (5061, "tcp"):   "SIP TLS",
    (4569, "udp"):   "IAX2 (Asterisk)",
    (1720, "tcp"):   "H.323",

    # ── Proxy / Reverse Proxy / Load Balancer ────────────────────────────
    (3128, "tcp"):   "Squid Proxy",
    (8118, "tcp"):   "Privoxy",
    (1080, "tcp"):   "SOCKS Proxy",
    (9050, "tcp"):   "Tor SOCKS",
    (9051, "tcp"):   "Tor Control",

    # ── Container / Orchestration ────────────────────────────────────────
    (2375, "tcp"):   "Docker API (unencrypted)",
    (2376, "tcp"):   "Docker API (TLS)",
    (6443, "tcp"):   "Kubernetes API",
    (10250, "tcp"):  "Kubelet",
    (2379, "tcp"):   "etcd Client",
    (2380, "tcp"):   "etcd Peer",
    (4001, "tcp"):   "etcd (legacy)",
    (8500, "tcp"):   "Consul HTTP",
    (8501, "tcp"):   "Consul HTTPS",
    (8300, "tcp"):   "Consul RPC",
    (8600, "udp"):   "Consul DNS",

    # ── CI/CD / DevOps ───────────────────────────────────────────────────
    (8080, "tcp"):   "HTTP Proxy / Alt",  # duplicate intentional — Jenkins etc.
    (50000, "tcp"):  "Jenkins Agent",
    (9418, "tcp"):   "Git Protocol",
    (5000, "tcp"):   "HTTP Dev (Flask/Gunicorn)",  # also Docker Registry

    # ── Monitoring / Observability ───────────────────────────────────────
    (3100, "tcp"):   "Loki",
    (9090, "tcp"):   "HTTP Admin (Cockpit/Prometheus)",
    (3000, "tcp"):   "HTTP Dev (Node/Rails)",  # also Grafana
    (8086, "tcp"):   "InfluxDB",
    (4317, "tcp"):   "OpenTelemetry gRPC",
    (4318, "tcp"):   "OpenTelemetry HTTP",
    (14268, "tcp"):  "Jaeger Collector",
    (16686, "tcp"):  "Jaeger UI",
    (9411, "tcp"):   "Zipkin",

    # ── gRPC / Thrift ────────────────────────────────────────────────────
    (50051, "tcp"):  "gRPC",

    # ── Syslog ───────────────────────────────────────────────────────────
    (514, "tcp"):    "Syslog",
    (514, "udp"):    "Syslog",
    (6514, "tcp"):   "Syslog TLS",

    # ── NTP ──────────────────────────────────────────────────────────────
    (123, "udp"):    "NTP",

    # ── DHCP ─────────────────────────────────────────────────────────────
    (67, "udp"):     "DHCP Server",
    (68, "udp"):     "DHCP Client",

    # ── TFTP ─────────────────────────────────────────────────────────────
    (69, "udp"):     "TFTP",

    # ── BGP / Routing ────────────────────────────────────────────────────
    (179, "tcp"):    "BGP",
    (646, "tcp"):    "LDP (Label Distribution Protocol)",
    (646, "udp"):    "LDP",

    # ── Printing ─────────────────────────────────────────────────────────
    (631, "tcp"):    "IPP / CUPS",
    (9100, "tcp"):   "JetDirect (Printer)",

    # ── Telnet ───────────────────────────────────────────────────────────
    (23, "tcp"):     "Telnet",
    (992, "tcp"):    "Telnet TLS",

    # ── WHOIS ────────────────────────────────────────────────────────────
    (43, "tcp"):     "WHOIS",

    # ── Finger ───────────────────────────────────────────────────────────
    (79, "tcp"):     "Finger",

    # ── NNTP ─────────────────────────────────────────────────────────────
    (119, "tcp"):    "NNTP",
    (563, "tcp"):    "NNTPS",

    # ── IRC ──────────────────────────────────────────────────────────────
    (6667, "tcp"):   "IRC",
    (6697, "tcp"):   "IRC TLS",

    # ── Bitcoin / Crypto ─────────────────────────────────────────────────
    (8333, "tcp"):   "Bitcoin",
    (18333, "tcp"):  "Bitcoin Testnet",
    (30303, "tcp"):  "Ethereum",
    (30303, "udp"):  "Ethereum",

    # ── Game Servers (common in enterprise IoT) ──────────────────────────
    (25565, "tcp"):  "Minecraft",
    (27015, "udp"):  "Steam/Source Engine",

    # ── Industrial / IoT ─────────────────────────────────────────────────
    (502, "tcp"):    "Modbus",
    (102, "tcp"):    "S7comm (Siemens)",
    (44818, "tcp"):  "EtherNet/IP (CIP)",
    (47808, "udp"):  "BACnet",
    (20000, "tcp"):  "DNP3",
    (4840, "tcp"):   "OPC UA",

    # ── macOS / Apple ────────────────────────────────────────────────────
    (5228, "tcp"):   "Google Play / FCM",
    (5223, "tcp"):   "XMPP Client TLS",  # also Apple Push

    # ── Misc ─────────────────────────────────────────────────────────────
    (111, "tcp"):    "SunRPC / Portmap",
    (111, "udp"):    "SunRPC / Portmap",
    (135, "tcp"):    "MS-RPC",
    (1900, "udp"):   "SSDP / UPnP",
    (5355, "udp"):   "LLMNR",
    (11371, "tcp"):  "OpenPGP Keyserver",
}

# Quick lookup for nmap service_name → friendly label (when port isn't in the
# static map).  This maps common nmap service strings to cleaner names.
NMAP_SERVICE_LABELS: Dict[str, str] = {
    "ssh":          "SSH",
    "http":         "HTTP",
    "https":        "HTTPS",
    "http-proxy":   "HTTP Proxy",
    "http-alt":     "HTTP (alt)",
    "ssl/http":     "HTTPS",
    "ssl/https":    "HTTPS",
    "ftp":          "FTP",
    "ftps":         "FTPS",
    "smtp":         "SMTP",
    "smtps":        "SMTPS",
    "submission":   "SMTP Submission",
    "pop3":         "POP3",
    "pop3s":        "POP3S",
    "imap":         "IMAP",
    "imaps":        "IMAPS",
    "domain":       "DNS",
    "dns":          "DNS",
    "ldap":         "LDAP",
    "ldaps":        "LDAPS",
    "mysql":        "MySQL",
    "ms-sql-s":     "MSSQL",
    "postgresql":   "PostgreSQL",
    "oracle-tns":   "Oracle DB",
    "mongod":       "MongoDB",
    "mongodb":      "MongoDB",
    "redis":        "Redis",
    "ms-wbt-server": "RDP",
    "rdp":          "RDP",
    "vnc":          "VNC",
    "vnc-http":     "VNC HTTP",
    "telnet":       "Telnet",
    "kerberos-sec": "Kerberos",
    "msrpc":        "MS-RPC",
    "netbios-ssn":  "NetBIOS",
    "microsoft-ds": "SMB",
    "nfs":          "NFS",
    "mqtt":         "MQTT",
    "amqp":         "AMQP",
    "xmpp-client":  "XMPP Client",
    "xmpp-server":  "XMPP S2S",
    "sip":          "SIP",
    "sips":         "SIP TLS",
    "snmp":         "SNMP",
    "ntp":          "NTP",
    "openvpn":      "OpenVPN",
    "isakmp":       "IKE (IPsec)",
    "ike":          "IKE (IPsec)",
    "pptp":         "PPTP",
    "l2tp":         "L2TP",
    "bgp":          "BGP",
    "ipp":          "IPP / CUPS",
    "syslog":       "Syslog",
    "rsync":        "Rsync",
    "docker":       "Docker API",
    "kubernetes":   "Kubernetes API",
    "etcd-client":  "etcd",
    "consul":       "Consul",
    "irc":          "IRC",
    "ircs-u":       "IRC TLS",
    "modbus":       "Modbus",
    "bacnet":       "BACnet",
    "dnp":          "DNP3",
    "rtsp":         "RTSP",
    "socks5":       "SOCKS Proxy",
    "squid-http":   "Squid Proxy",
    "finger":       "Finger",
    "whois":        "WHOIS",
    "nntp":         "NNTP",
    "nntps":        "NNTPS",
    "git":          "Git",
    "svn":          "SVN",
    "tftp":         "TFTP",
    "dhcps":        "DHCP",
    "upnp":         "UPnP",
}


def resolve_service_name(
    port: Optional[int],
    protocol: Optional[str],
    service_type: str,
    *,
    nmap_service: Optional[str] = None,
    nmap_product: Optional[str] = None,
    nmap_tunnel: Optional[str] = None,
) -> str:
    """Resolve a human-readable service name from port/protocol/service_type.

    Resolution tiers:
    1. Static IANA well-known port map.
    2. Nmap detected service name (if provided).
    3. Intelligent fallback from service_type + port.

    Parameters
    ----------
    port : int | None
        Port number.
    protocol : str | None
        ``"tcp"`` or ``"udp"``.
    service_type : str
        The service_type from crypto_algorithm_finding (ssh/tls/starttls/…).
    nmap_service : str | None
        Nmap-detected service name (e.g. ``"http"``).
    nmap_product : str | None
        Nmap-detected product string (e.g. ``"OpenSSH"``).
    nmap_tunnel : str | None
        Nmap tunnel indicator (``"ssl"`` if TLS-wrapped).

    Returns
    -------
    str
        Human-readable service name.
    """
    proto = (protocol or "tcp").lower()

    # ── Tier 1: Static well-known port lookup ─────────────────────────────
    if port is not None:
        key = (port, proto)
        label = WELL_KNOWN_SERVICES.get(key)
        if label:
            return label

    # ── Tier 2: Nmap service name ─────────────────────────────────────────
    if nmap_service:
        nmap_svc = nmap_service.lower().strip()
        # If nmap says it's tunneled in SSL, prefer the SSL variant
        if nmap_tunnel and nmap_tunnel.lower() == "ssl":
            tls_label = NMAP_SERVICE_LABELS.get(f"ssl/{nmap_svc}")
            if tls_label:
                return tls_label
        label = NMAP_SERVICE_LABELS.get(nmap_svc)
        if label:
            # Append nmap product for extra context if present
            if nmap_product:
                return f"{label} ({nmap_product})"
            return label
        # Unknown nmap service — capitalize it
        clean = nmap_svc.replace("-", " ").title()
        if nmap_product:
            return f"{clean} ({nmap_product})"
        return clean

    # ── Tier 3: Intelligent fallback ──────────────────────────────────────
    return _fallback_service_name(port, proto, service_type)


def _fallback_service_name(
    port: Optional[int], protocol: str, service_type: str
) -> str:
    """Generate a reasonable label when neither static map nor nmap matched."""
    svc = service_type.lower()

    # Map service_type to a base label
    _type_labels: Dict[str, str] = {
        "ssh":          "SSH",
        "tls":          "TLS",
        "starttls":     "STARTTLS",
        "certificate":  "Certificate",
        "db_crypto":    "Database TLS",
        "vpn":          "VPN",
        "quic":         "QUIC",
        "mqtt":         "MQTT",
        "other":        "Service",
    }
    base = _type_labels.get(svc, svc.upper())

    if port is not None:
        return f"{base} (port {port}/{protocol})"
    return base


# ═══════════════════════════════════════════════════════════════════════════════
# § 2  ALGORITHM ROLE RESOLVER
# ═══════════════════════════════════════════════════════════════════════════════

# Role templates: (service_type, kb_type) → description template
# {svc} = resolved service name, {port_str} = "853/tcp" or ""
_ROLE_TEMPLATES: Dict[Tuple[str, str], str] = {
    # ── SSH ───────────────────────────────────────────────────────────────
    ("ssh", "hash"):        "Hash function in SSH key exchange ({svc} · {port_str})",
    ("ssh", "mac"):         "MAC algorithm for SSH session integrity ({svc} · {port_str})",
    ("ssh", "symmetric"):   "Symmetric cipher for SSH traffic encryption ({svc} · {port_str})",
    ("ssh", "asymmetric"):  "Host key / authentication algorithm ({svc} · {port_str})",
    ("ssh", "_ssh_kex"):    "Key exchange algorithm ({svc} · {port_str})",
    ("ssh", "aead"):        "AEAD cipher for SSH encryption ({svc} · {port_str})",
    ("ssh", "protocol"):    "SSH protocol version ({svc} · {port_str})",
    ("ssh", "configuration"): "SSH configuration ({svc} · {port_str})",

    # ── TLS ───────────────────────────────────────────────────────────────
    ("tls", "hash"):        "Hash function in TLS cipher suite ({svc} · {port_str})",
    ("tls", "symmetric"):   "Symmetric cipher in TLS handshake ({svc} · {port_str})",
    ("tls", "asymmetric"):  "Key exchange / signature algorithm in TLS ({svc} · {port_str})",
    ("tls", "aead"):        "AEAD cipher for TLS encryption ({svc} · {port_str})",
    ("tls", "protocol"):    "TLS/SSL protocol version ({svc} · {port_str})",
    ("tls", "mac"):         "MAC in TLS cipher suite ({svc} · {port_str})",
    ("tls", "configuration"): "TLS configuration ({svc} · {port_str})",

    # ── STARTTLS ──────────────────────────────────────────────────────────
    ("starttls", "hash"):        "Hash in STARTTLS cipher suite ({svc} · {port_str})",
    ("starttls", "symmetric"):   "Symmetric cipher via STARTTLS ({svc} · {port_str})",
    ("starttls", "asymmetric"):  "Key exchange / signature via STARTTLS ({svc} · {port_str})",
    ("starttls", "aead"):        "AEAD cipher via STARTTLS ({svc} · {port_str})",
    ("starttls", "protocol"):    "TLS protocol version via STARTTLS ({svc} · {port_str})",
    ("starttls", "mac"):         "MAC in STARTTLS cipher suite ({svc} · {port_str})",
    ("starttls", "configuration"): "STARTTLS configuration ({svc} · {port_str})",

    # ── Certificate ───────────────────────────────────────────────────────
    ("certificate", "hash"):      "Hash in X.509 certificate signature ({svc} · {port_str})",
    ("certificate", "asymmetric"): "Public key algorithm in X.509 certificate ({svc} · {port_str})",
    ("certificate", "symmetric"):  "Symmetric algorithm in certificate ({svc} · {port_str})",
    ("certificate", "protocol"):  "Certificate protocol ({svc} · {port_str})",
    ("certificate", "configuration"): "Certificate configuration ({svc} · {port_str})",

    # ── Database TLS ──────────────────────────────────────────────────────
    ("db_crypto", "hash"):      "Hash in database TLS cipher suite ({svc} · {port_str})",
    ("db_crypto", "symmetric"): "Symmetric cipher for database TLS ({svc} · {port_str})",
    ("db_crypto", "asymmetric"): "Key exchange for database TLS ({svc} · {port_str})",
    ("db_crypto", "aead"):      "AEAD cipher for database TLS ({svc} · {port_str})",
    ("db_crypto", "protocol"):  "TLS protocol version for database ({svc} · {port_str})",
    ("db_crypto", "mac"):       "MAC in database TLS cipher suite ({svc} · {port_str})",
    ("db_crypto", "configuration"): "Database TLS configuration ({svc} · {port_str})",

    # ── VPN / IKE / IPsec ────────────────────────────────────────────────
    ("vpn", "hash"):        "Hash / PRF in IKE/IPsec negotiation ({svc})",
    ("vpn", "symmetric"):   "Symmetric cipher for IKE/IPsec tunnel ({svc})",
    ("vpn", "asymmetric"):  "Diffie-Hellman group for IKE key exchange ({svc})",
    ("vpn", "aead"):        "AEAD cipher for IKE/IPsec ({svc})",
    ("vpn", "protocol"):    "VPN protocol version ({svc})",
    ("vpn", "mac"):         "Integrity algorithm for IKE/IPsec ({svc})",
    ("vpn", "configuration"): "VPN configuration ({svc})",

    # ── QUIC ──────────────────────────────────────────────────────────────
    ("quic", "protocol"):   "QUIC transport protocol version ({svc} · {port_str})",
    ("quic", "hash"):       "Hash in QUIC TLS handshake ({svc} · {port_str})",
    ("quic", "symmetric"):  "Symmetric cipher in QUIC ({svc} · {port_str})",
    ("quic", "asymmetric"): "Key exchange in QUIC TLS ({svc} · {port_str})",
    ("quic", "aead"):       "AEAD cipher for QUIC ({svc} · {port_str})",
    ("quic", "mac"):        "MAC in QUIC TLS ({svc} · {port_str})",

    # ── MQTT ──────────────────────────────────────────────────────────────
    ("mqtt", "hash"):       "Hash in MQTT TLS cipher suite ({svc} · {port_str})",
    ("mqtt", "symmetric"):  "Symmetric cipher for MQTT TLS ({svc} · {port_str})",
    ("mqtt", "asymmetric"): "Key exchange for MQTT TLS ({svc} · {port_str})",
    ("mqtt", "aead"):       "AEAD cipher for MQTT TLS ({svc} · {port_str})",
    ("mqtt", "protocol"):   "TLS protocol version for MQTT ({svc} · {port_str})",
    ("mqtt", "mac"):        "MAC in MQTT TLS cipher suite ({svc} · {port_str})",
    ("mqtt", "configuration"): "MQTT TLS configuration ({svc} · {port_str})",

    # ── Other ─────────────────────────────────────────────────────────────
    ("other", "hash"):      "Hash function ({svc} · {port_str})",
    ("other", "symmetric"): "Symmetric cipher ({svc} · {port_str})",
    ("other", "asymmetric"): "Key exchange / signature algorithm ({svc} · {port_str})",
    ("other", "aead"):      "AEAD cipher ({svc} · {port_str})",
    ("other", "protocol"):  "Protocol version ({svc} · {port_str})",
    ("other", "mac"):       "MAC algorithm ({svc} · {port_str})",
    ("other", "configuration"): "Service configuration ({svc} · {port_str})",
}


def resolve_algorithm_role(
    canonical_name: str,
    kb_type: Optional[str],
    service_type: str,
    service_name: str,
    port: Optional[int] = None,
    protocol: Optional[str] = None,
) -> str:
    """Build a human-readable string describing what the algorithm does in context.

    Parameters
    ----------
    canonical_name : str
        The canonical algorithm name (e.g. ``"SHA-1"``).
    kb_type : str | None
        Algorithm category from KB (``"hash"`` / ``"symmetric"`` / ``"asymmetric"`` / …).
    service_type : str
        Raw service_type (``"ssh"`` / ``"tls"`` / ``"certificate"`` / …).
    service_name : str
        Resolved human-readable service name (``"DoT"`` / ``"SMTPS"`` / …).
    port : int | None
        Port number.
    protocol : str | None
        ``"tcp"`` or ``"udp"``.

    Returns
    -------
    str
        Contextual description.
    """
    port_str = ""
    if port is not None:
        proto = (protocol or "tcp").lower()
        port_str = f"{port}/{proto}"

    tip = (kb_type or "").strip().lower() if kb_type else ""
    svc_type = service_type.lower()

    # ── Special case: SSH "asymmetric" covers BOTH host keys and KEX ────
    # DH-*, ECDH-*, Curve25519-* are key exchange algorithms, not host keys.
    # RSA-*, ECDSA-*, Ed25519-*, DSA-* are host key / authentication algorithms.
    effective_tip = tip
    if svc_type == "ssh" and tip == "asymmetric":
        algo_upper = canonical_name.upper()
        if any(algo_upper.startswith(prefix) for prefix in (
            "DH-", "ECDH-", "CURVE25519", "X25519", "X448",
            "DIFFIE-HELLMAN", "SNTRUP",
        )):
            effective_tip = "_ssh_kex"  # internal key for KEX-specific template

    # Look up the template
    template = _ROLE_TEMPLATES.get((svc_type, effective_tip))

    if template:
        role = template.format(svc=service_name, port_str=port_str)
    else:
        # Generic fallback when service_type or kb_type is unknown
        if tip:
            role = f"{tip.capitalize()} algorithm ({service_name}"
        else:
            role = f"Cryptographic primitive ({service_name}"
        if port_str:
            role += f" · {port_str})"
        else:
            role += ")"

    return role


# ═══════════════════════════════════════════════════════════════════════════════
# § 3  CONTEXTUAL ADVICE GENERATOR
# ═══════════════════════════════════════════════════════════════════════════════

# Per-service remediation hints — generic, not infrastructure-specific.
# Appended to the KB's generic advice to give actionable, service-specific guidance.

_SERVICE_REMEDIATION: Dict[str, str] = {
    "ssh": (
        "Configuration: Edit /etc/ssh/sshd_config — use Ciphers, MACs, KexAlgorithms, "
        "and HostKeyAlgorithms directives to restrict to modern algorithms. "
        "Regenerate host keys if needed (ssh-keygen -t ed25519). "
        "Restart: systemctl restart sshd."
    ),
    "tls": (
        "Update TLS configuration in your web/application server: "
        "Nginx: ssl_protocols, ssl_ciphers directives; "
        "Apache: SSLProtocol, SSLCipherSuite; "
        "HAProxy: ssl-default-bind-ciphers. "
        "Use Mozilla SSL Configuration Generator (https://ssl-config.mozilla.org/) "
        "for recommended settings."
    ),
    "starttls": (
        "Update mail/service TLS settings: "
        "Postfix: smtpd_tls_mandatory_ciphers, smtpd_tls_mandatory_protocols; "
        "Dovecot: ssl_cipher_list, ssl_min_protocol; "
        "Exim: tls_require_ciphers. "
        "For XMPP (ejabberd/Prosody): update c2s_ciphers / s2s_ciphers."
    ),
    "certificate": (
        "Re-issue the certificate with a stronger signature algorithm. "
        "Generate a new CSR: openssl req -new -newkey rsa:4096 -sha256 -nodes -keyout server.key -out server.csr. "
        "For ECDSA: openssl ecparam -genkey -name prime256v1 | openssl ec -out server.key. "
        "Ensure the CA signs with SHA-256 or SHA-384."
    ),
    "db_crypto": (
        "Update database TLS configuration: "
        "PostgreSQL: ssl_ciphers in postgresql.conf; "
        "MySQL/MariaDB: tls-ciphersuites, tls-version in my.cnf; "
        "MongoDB: net.tls.disabledProtocols; "
        "Redis: tls-ciphers, tls-ciphersuites in redis.conf."
    ),
    "vpn": (
        "Update IKE/IPsec proposals: "
        "StrongSwan: ike= and esp= in ipsec.conf (e.g. ike=aes256gcm16-sha384-ecp384); "
        "Libreswan: ike= and phase2alg=; "
        "OpenVPN: cipher and auth directives in .ovpn config; "
        "WireGuard uses modern primitives by default — upgrade version if needed."
    ),
    "mqtt": (
        "Update MQTT broker TLS settings: "
        "Mosquitto: set tls_version and ciphers in mosquitto.conf; "
        "EMQX: listener.ssl.ciphers; "
        "HiveMQ: tls-cipher-suites in config.xml."
    ),
    "quic": (
        "QUIC uses TLS 1.3 exclusively — update to the latest QUIC/HTTP3 "
        "library version. Ensure only TLS 1.3 cipher suites are configured. "
        "Check server implementation: Nginx (quic_gso), Caddy, LiteSpeed."
    ),
    "other": (
        "Consult the service documentation for TLS/crypto configuration options. "
        "Disable deprecated protocols (SSLv3, TLS 1.0, TLS 1.1) and weak ciphers. "
        "Use modern cipher suites with PFS (ECDHE + AES-GCM or ChaCha20-Poly1305)."
    ),
}

# Service-name-based remediation overrides.
# When the resolved service_name contains one of these keywords, override the
# generic service_type remediation.  Checked BEFORE the service_type lookup.
_SERVICE_NAME_REMEDIATION: Dict[str, str] = {
    "snmp": (
        "Upgrade to SNMPv3 with USM (User-based Security Model) in authPriv mode. "
        "Use SHA-256 (or SHA-384) for authentication and AES-256-CFB for privacy. "
        "Disable SNMPv1 and SNMPv2c community strings entirely. "
        "Net-SNMP: configure createUser with SHA/AES in snmpd.conf; "
        "Cisco IOS: snmp-server user <user> <group> v3 auth sha256 <pass> priv aes 256 <pass>."
    ),
    "smtp": (
        "Update mail server TLS configuration: "
        "Postfix: smtpd_tls_mandatory_protocols, smtpd_tls_mandatory_ciphers, "
        "smtpd_tls_exclude_ciphers in main.cf; "
        "Dovecot: ssl_cipher_list, ssl_min_protocol in 10-ssl.conf; "
        "Exim: tls_require_ciphers directive. "
        "Use Mozilla SSL Configuration Generator for recommended cipher suites."
    ),
    "smtps": (
        "Update mail server TLS configuration: "
        "Postfix: smtpd_tls_mandatory_protocols, smtpd_tls_mandatory_ciphers, "
        "smtpd_tls_exclude_ciphers in main.cf; "
        "Dovecot: ssl_cipher_list, ssl_min_protocol in 10-ssl.conf; "
        "Exim: tls_require_ciphers directive. "
        "Use Mozilla SSL Configuration Generator for recommended cipher suites."
    ),
    "imap": (
        "Update mail server TLS configuration: "
        "Dovecot: ssl_cipher_list, ssl_min_protocol in 10-ssl.conf; "
        "Cyrus IMAP: tls_ciphers in imapd.conf. "
        "Ensure TLS 1.2+ is required for all IMAP connections."
    ),
    "pop3": (
        "Update mail server TLS configuration: "
        "Dovecot: ssl_cipher_list, ssl_min_protocol in 10-ssl.conf; "
        "Ensure TLS 1.2+ is required for all POP3 connections."
    ),
    "ldap": (
        "Update OpenLDAP TLS configuration: "
        "slapd.conf: TLSCipherSuite / TLSProtocolMin directives; "
        "cn=config (OLC): olcTLSCipherSuite, olcTLSProtocolMin attributes. "
        "For 389 Directory Server / RHDS: nsslapd-ssl-cipher-pref in dse.ldif. "
        "For Active Directory: configure via Group Policy or certutil."
    ),
    "rdp": (
        "Update RDP TLS settings via Group Policy: "
        "Computer Configuration → Administrative Templates → Windows Components "
        "→ Remote Desktop Services → Security Layer = SSL (TLS 1.0). "
        "Use 'SSL (TLS 1.2)' and set minimum cipher suite level. "
        "Alternatively configure via registry: "
        "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL."
    ),
    "kubernetes": (
        "Update Kubernetes API server TLS configuration: "
        "kube-apiserver flags: --tls-cipher-suites, --tls-min-version; "
        "etcd: --cipher-suites flag; "
        "kubelet: tlsCipherSuites in kubelet-config.yaml."
    ),
    "docker": (
        "Update Docker daemon TLS configuration: "
        "daemon.json: tlscacert, tlscert, tlskey; "
        "Use --tlsverify flag; set TLS 1.2+ minimum in dockerd config."
    ),
    "sip": (
        "Update SIP/VoIP TLS settings: "
        "Asterisk: tlscipherlist in sip.conf or pjsip.conf; "
        "Kamailio: tls.cfg cipher_list; "
        "FreeSWITCH: tls-cipher-suite in internal.xml."
    ),
}

# Extra context for specific algorithm scenarios
_ALGORITHM_CONTEXT: Dict[str, str] = {
    "no_encryption": (
        "⚠ CRITICAL: No encryption detected — traffic is transmitted in plaintext. "
        "Enable TLS/SSL immediately. All data, including credentials, is exposed to interception."
    ),
    "plaintext_service": (
        "⚠ CRITICAL: Service is running without encryption. "
        "Configure the service to require TLS for all connections."
    ),
    "DH-1024": (
        "⚠ CRITICAL: DH-1024 is broken by the Logjam attack (2015) — a nation-state "
        "adversary can downgrade and decrypt in real-time. Academic 1024-bit DH breaks "
        "have been demonstrated. Also vulnerable to Shor's algorithm (quantum). "
        "Replace with DH-3072+, ECDH-P256+, or X25519 immediately."
    ),
    "DH-2048": (
        "DH-2048 provides adequate classical security today but offers no post-quantum "
        "resistance (Shor's algorithm). Upgrade to ECDH (P-256/P-384) or X25519 for "
        "better performance and equivalent security; consider DH-3072+ if ECDH is not supported."
    ),
    "DSA-1024": (
        "⚠ CRITICAL: DSA-1024 was deprecated by NIST in 2013 (FIPS 186-4). "
        "Key size is insufficient against classical attacks; also vulnerable to "
        "Shor's algorithm (quantum). Replace with Ed25519, ECDSA-P256+, or RSA-3072+."
    ),
    "RSA-1024": (
        "⚠ CRITICAL: RSA-1024 is considered broken — academic factoring is feasible "
        "and nation-state adversaries can break it. Deprecated by NIST since 2013. "
        "Replace with RSA-3072+, ECDSA-P256+, or Ed25519."
    ),
    "RC4": (
        "⚠ CRITICAL: RC4 is broken. Multiple practical attacks exist (NOMORE, Bar-Mitzvah, "
        "RC4 BIASES). Prohibited by RFC 7465 (2015). Remove from all cipher suites."
    ),
    "3DES": (
        "3DES (Triple-DES) has a 64-bit block size vulnerable to the Sweet32 birthday "
        "attack (CVE-2016-2183). Deprecated by NIST SP 800-131A Rev.2 (2019). "
        "Replace with AES-128+ in all configurations."
    ),
    "MD5": (
        "⚠ CRITICAL: MD5 is cryptographically broken — collision attacks are trivial "
        "(seconds on commodity hardware). Must not be used for signatures, MACs, or "
        "integrity. Replace with SHA-256+."
    ),
    "SHA-1": (
        "SHA-1 collision attacks are practical (SHAttered, 2017; Shambles, 2020). "
        "Deprecated for digital signatures by NIST and all major browsers. "
        "Replace with SHA-256 or SHA-384."
    ),
}


# ── Process-aware remediation (credentialed inspection ground truth) ─────────
# When authenticated host inspection identifies the ACTUAL process bound to a
# port, its software family is ground truth and beats the network-scan service
# guess (nmap can mislabel a Go service as "Nagios NSCA"). These entries map a
# well-known software family to its real TLS/crypto configuration surface — they
# are GENERAL knowledge about the software, not tied to any one host. Matched by
# substring against the detected process command name (basename, lower-cased);
# ordered most-specific first. Unknown processes fall back to runtime-level or
# generic guidance, so the tool degrades gracefully on any machine.
_PROCESS_REMEDIATION: List[Tuple[Tuple[str, ...], str, str]] = [
    (("nginx",), "Nginx",
     "In the http/server block set ssl_protocols TLSv1.2 TLSv1.3, a modern ssl_ciphers "
     "list (ECDHE+AES-GCM / ChaCha20-Poly1305) and ssl_prefer_server_ciphers on; then "
     "nginx -s reload."),
    (("apache2", "httpd"), "Apache httpd",
     "In the SSL vhost set SSLProtocol -all +TLSv1.2 +TLSv1.3, a modern SSLCipherSuite and "
     "SSLHonorCipherOrder on; then apachectl graceful."),
    (("haproxy",), "HAProxy",
     "In haproxy.cfg global set ssl-default-bind-options ssl-min-ver TLSv1.2 plus "
     "ssl-default-bind-ciphers / ssl-default-bind-ciphersuites; reload the service."),
    (("traefik",), "Traefik",
     "Define a tls.options block in the dynamic config with minVersion: VersionTLS12 "
     "(or VersionTLS13) and an explicit cipherSuites list, and reference it from the "
     "router/entryPoint. Traefik is a Go service — this config, not a library upgrade, "
     "sets the floor."),
    (("caddy",), "Caddy",
     "Caddy uses modern TLS by default; pin a floor with `tls { protocols tls1.2 tls1.3 }` "
     "in the site block, then caddy reload."),
    (("envoy",), "Envoy",
     "In the listener transport_socket set tls_params.tls_minimum_protocol_version: TLSv1_2 "
     "and cipher_suites; push via xDS or static config."),
    (("lighttpd",), "lighttpd",
     "In the mod_openssl config set ssl.openssl.ssl-conf-cmd = (\"MinProtocol\" => "
     "\"TLSv1.2\", \"CipherString\" => \"...\") (lighttpd 1.4.56+) or ssl.cipher-list on "
     "older builds; reload lighttpd."),
    (("squid",), "Squid",
     "On the https_port / http_port line set tls-min-version=1.2 and a modern cipher / "
     "options=NO_SSLv3,NO_TLSv1,NO_TLSv1_1; reload squid."),
    (("gunicorn", "uwsgi", "php-fpm", "puma", "unicorn", "passenger", "mongrel", "hypercorn",
      "daphne", "waitress"), "Application server (behind a proxy)",
     "This is an application server that normally sits behind a TLS-terminating reverse "
     "proxy — set the TLS floor (TLS 1.2+, AEAD ciphers) on that proxy (nginx/Apache/"
     "HAProxy/Traefik). If it terminates TLS directly, configure the minimum version and "
     "ciphers in the app's own TLS/SSLContext settings."),
    (("consul",), "HashiCorp Consul",
     "In the agent HCL set tls { defaults { tls_min_version = \"TLSv1_2\"; "
     "tls_cipher_suites = \"...\" } }; apply with consul reload / SIGHUP."),
    (("vault",), "HashiCorp Vault",
     "In vault.hcl set listener \"tcp\" { tls_min_version = \"tls12\"; "
     "tls_cipher_suites = \"...\" }; restart Vault."),
    (("etcd",), "etcd",
     "Start etcd with --tls-min-version=TLS1.2 and --cipher-suites=<modern list> for peer "
     "and client listeners. etcd is a Go service — these flags set the floor."),
    (("prometheus",), "Prometheus",
     "Run with --web.config.file pointing to a web config containing "
     "tls_server_config: { min_version: TLS12, cipher_suites: [...] }; reload with SIGHUP."),
    (("grafana",), "Grafana",
     "In grafana.ini [server] set protocol = https and min_tls_version = TLS1.2; "
     "restart grafana-server."),
    (("kube-apiserver", "kubelet", "kube-", "k3s"), "Kubernetes",
     "kube-apiserver: --tls-min-version=VersionTLS12 --tls-cipher-suites=<list>; "
     "kubelet: tlsMinVersion / tlsCipherSuites in the kubelet config."),
    (("dockerd",), "Docker daemon",
     "In daemon.json enforce TLS (tlsverify, tlscacert/tlscert/tlskey) or front the API "
     "with a TLS 1.2+ terminating proxy."),
    (("postgres", "postmaster"), "PostgreSQL",
     "In postgresql.conf set ssl = on, ssl_min_protocol_version = 'TLSv1.2' and a modern "
     "ssl_ciphers list; reload with SELECT pg_reload_conf()."),
    (("mariadbd", "mysqld", "mariadb", "mysql"), "MySQL / MariaDB",
     "In my.cnf [mysqld] set tls_version = TLSv1.2,TLSv1.3 and ssl_cipher / "
     "tls_ciphersuites to a modern suite; restart the server."),
    (("redis",), "Redis",
     "In redis.conf set tls-protocols \"TLSv1.2 TLSv1.3\", tls-ciphers / tls-ciphersuites, "
     "and require TLS on the port; restart redis."),
    (("mongod", "mongo"), "MongoDB",
     "In mongod.conf net.tls set mode: requireTLS and disabledProtocols: TLS1_0,TLS1_1; "
     "restart mongod."),
    (("pgbouncer",), "PgBouncer",
     "In pgbouncer.ini set client_tls_sslmode / server_tls_sslmode = require and "
     "client_tls_protocols = secure (TLS 1.2+) plus client_tls_ciphers; reload pgbouncer."),
    (("memcached",), "Memcached",
     "Run memcached 1.6+ with TLS enabled (-Z) and set -o ssl_min_version=tlsv1_2 plus "
     "ssl_ciphers; older builds have no TLS — front it with stunnel/a TLS proxy."),
    (("influxd", "influxdb", "victoria", "nats-server", "clickhouse"),
     "Time-series / streaming datastore (Go)",
     "Set the service's TLS options to require TLS 1.2+ with AEAD ciphers (InfluxDB "
     "[http] tls-* ; VictoriaMetrics -tls* flags; NATS tls{} block; ClickHouse "
     "<openSSL><server>). Most are Go/C++ services — the floor is set in their config, "
     "not a library upgrade."),
    (("cockroach",), "CockroachDB",
     "Run in secure mode (--certs-dir) with current certificates; CockroachDB (a Go "
     "service) negotiates TLS 1.2+ once secured."),
    (("cassandra",), "Apache Cassandra",
     "In cassandra.yaml server_encryption_options / client_encryption_options set "
     "protocol: TLS, accepted_protocols and cipher_suites (modern); restart the node."),
    (("java", "tomcat", "catalina", "kafka", "elasticsearch", "solr", "jetty", "cassandra"),
     "JVM service (Tomcat / Jetty / Kafka / Elasticsearch …)",
     "This is a JVM process. Set the connector TLS in the app (Tomcat server.xml "
     "SSLHostConfig protocols/ciphers; Jetty sslContextFactory; Kafka ssl.enabled.protocols "
     "/ ssl.cipher.suites) AND the JVM-wide floor in java.security "
     "(jdk.tls.disabledAlgorithms += TLSv1, TLSv1.1, 3DES_EDE_CBC, RC4)."),
    (("dovecot",), "Dovecot",
     "In 10-ssl.conf set ssl_min_protocol = TLSv1.2 and a modern ssl_cipher_list; "
     "doveadm reload."),
    (("smtpd", "postfix"), "Postfix",
     "In main.cf set smtpd_tls_mandatory_protocols = >=TLSv1.2, "
     "smtpd_tls_mandatory_ciphers = high and smtpd_tls_exclude_ciphers = aNULL, RC4, 3DES; "
     "postfix reload."),
    (("exim",), "Exim",
     "Set tls_require_ciphers and require TLS 1.2+ in the Exim config; restart exim."),
    (("slapd",), "OpenLDAP (slapd)",
     "In cn=config set olcTLSProtocolMin: 3.3 (TLS 1.2) and a modern olcTLSCipherSuite "
     "(or slapd.conf TLSProtocolMin / TLSCipherSuite); restart slapd."),
    (("mosquitto",), "Mosquitto (MQTT)",
     "In mosquitto.conf set tls_version tlsv1.2 (or tlsv1.3) and ciphers / ciphers_tls1.3; "
     "restart the broker."),
    (("rabbitmq", "beam.smp"), "RabbitMQ",
     "In rabbitmq.conf set ssl_options.versions (tlsv1.2 / tlsv1.3) and ssl_options.ciphers; "
     "restart the node."),
    (("openvpn",), "OpenVPN",
     "In the .conf set tls-version-min 1.2, data-ciphers AES-256-GCM:AES-128-GCM and a "
     "modern tls-cipher; restart the tunnel."),
    (("charon", "strongswan", "pluto", "ipsec", "libreswan"), "IPsec (strongSwan / Libreswan)",
     "Use strong proposals: ike=aes256gcm16-prfsha384-ecp384, esp=aes256gcm16-ecp384 "
     "(strongSwan swanctl/ipsec.conf) or ike= / phase2alg= (Libreswan); reload the daemon."),
    (("sshd", "dropbear"), "OpenSSH (sshd)",
     "In sshd_config restrict KexAlgorithms, Ciphers, MACs and HostKeyAlgorithms to modern "
     "values (curve25519-sha256, aes256-gcm@openssh.com, hmac-sha2-512-etm@openssh.com, "
     "ssh-ed25519); regenerate weak host keys with ssh-keygen -t ed25519; restart sshd."),
    (("named", "unbound", "coredns", "knot"), "DNS server (DoT / DoH)",
     "For DNS-over-TLS restrict to TLS 1.2+ in the resolver TLS config (Unbound tls-* "
     "options; BIND tls / DoH; CoreDNS tls plugin); reload."),
    (("stunnel",), "stunnel",
     "In stunnel.conf set sslVersionMin = TLSv1.2, modern ciphers/ciphersuites and "
     "options = NO_SSLv3; restart stunnel."),
    (("socat", "ncat", "netcat"), "socat / ncat relay",
     "This port is served by a raw relay (socat/ncat), usually WITHOUT TLS — it forwards "
     "or echoes bytes. Terminate TLS in a real server, use socat OPENSSL-LISTEN with a cert "
     "and openssl-min-proto TLS1.2, or place it behind a TLS-terminating proxy."),
]

# Language-runtime fallback: when the process is an unrecognised binary but the
# detected runtime is a general-purpose language, the TLS floor lives in the
# application's code/config for that runtime — not a library upgrade.
_RUNTIME_CODE_GUIDANCE: Dict[str, str] = {
    "go": (
        "As a Go binary, the TLS floor is set in code via "
        "tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: [...]} — rebuild the "
        "service with the desired minimum (Go's crypto/tls has no external config file)."
    ),
    "jdk": (
        "As a JVM service, enforce the floor in java.security "
        "(jdk.tls.disabledAlgorithms += TLSv1, TLSv1.1, 3DES_EDE_CBC, RC4) and in the "
        "application's own connector/SSLContext configuration."
    ),
    "python": (
        "As a Python service, set the floor in code: ctx.minimum_version = "
        "ssl.TLSVersion.TLSv1_2 and ctx.set_ciphers('ECDHE+AESGCM:...') on the SSLContext."
    ),
    "node": (
        "As a Node.js service, set minVersion: 'TLSv1.2' and a modern ciphers list in the "
        "tls/https server options; keep the bundled OpenSSL current."
    ),
}


def _protocolize_advice(advice: str, service_type: str, service_name: str) -> str:
    """Correct a protocol-hard-coded KB recommendation to the actual service.

    Some knowledge-base recommendations phrase a generic measure as "… for TLS"
    (e.g. "Implement hybrid key exchange for TLS: ECDH-P256 + ML-KEM"). That reads
    wrong on an SSH, IPsec or other non-TLS service. Re-target the qualifier to the
    protocol actually in use — or drop it when the service is unknown/non-TLS —
    without touching the (read-only) knowledge base. General: keyed on protocol
    families, so it works for any service the tool encounters.
    """
    if not advice or "for TLS" not in advice:
        return advice
    ctx = f"{service_type} {service_name}".lower()
    tls_family = ("tls", "https", "ssl", "quic", "starttls", "smtps", "imaps",
                  "pop3s", "ldaps", "mqtt", "dot", "doh", "sip", "ftps")
    if "ssh" in ctx:
        return advice.replace("for TLS", "for SSH")
    if any(k in ctx for k in ("ipsec", "ike", "vpn", "wireguard")):
        return advice.replace("for TLS", "for IPsec/IKE")
    if not any(k in ctx for k in tls_family):
        # Non-TLS or unknown service: drop the protocol qualifier so the advice
        # stays correct (the service-specific guidance below localises it anyway).
        return advice.replace(" for TLS", "")
    return advice  # genuine TLS service — the qualifier is correct.


def _normalize_process(process_name: Optional[str]) -> str:
    """Reduce a raw process command to a lower-case basename for matching."""
    if not process_name:
        return ""
    name = str(process_name).strip().lower()
    # Drop path and arguments, keep the executable's basename.
    name = re.split(r"[\s]", name, 1)[0]
    name = name.rsplit("/", 1)[-1]
    return name


def _process_guidance(
    process_name: Optional[str],
    runtime_name: Optional[str],
    runtime_version: Optional[str],
) -> Optional[str]:
    """Return credentialed, process-aware remediation guidance, or None.

    Resolution: known software family (by process name) → language-runtime
    code-level guidance (by detected runtime) → a named-but-generic fallback that
    still beats a mislabelled network-scan service name. Returns None only when
    no process was identified at all (caller then uses the scan-based guidance).
    """
    proc = _normalize_process(process_name)
    rt = (runtime_name or "").strip().lower()
    rt_disp = f"{runtime_name} {runtime_version}".strip() if runtime_name else None
    ident = f"process '{process_name}'" + (f" ({rt_disp})" if rt_disp else "")

    if proc:
        for keywords, label, guidance in _PROCESS_REMEDIATION:
            if any(kw in proc for kw in keywords):
                return (
                    f"Credentialed inspection identified this service as {ident}; "
                    f"guidance for {label}: {guidance}"
                )
    # No known-software match: fall back to the runtime's code-level surface.
    rt_key = rt if rt in _RUNTIME_CODE_GUIDANCE else None
    if rt_key:
        return (
            f"Credentialed inspection identified this service as {ident}. "
            f"{_RUNTIME_CODE_GUIDANCE[rt_key]}"
        )
    # A process was seen but is unrecognised: name it honestly and give the
    # protocol-level baseline (still more accurate than the scan's service guess).
    if proc:
        return (
            f"Credentialed inspection identified this service as {ident}. Restrict it to "
            f"TLS 1.2+ (prefer TLS 1.3) with AEAD cipher suites (AES-GCM / "
            f"ChaCha20-Poly1305) and disable SSLv3 / TLS 1.0 / TLS 1.1; consult the "
            f"software's documentation for the exact directive."
        )
    return None


def generate_contextual_advice(
    canonical_name: str,
    kb_advice: Optional[str],
    service_type: str,
    service_name: str,
    algorithm_role: str,
    host_process: Optional[str] = None,
    host_runtime: Optional[Tuple[Optional[str], Optional[str]]] = None,
) -> str:
    """Generate context-rich, service-specific remediation advice.

    Combines:
    1. Algorithm-specific context (if applicable)
    2. The original KB advice
    3. Service-specific remediation steps

    Parameters
    ----------
    canonical_name : str
        Canonical algorithm name.
    kb_advice : str | None
        Original KB recommendation text.
    service_type : str
        Raw service_type.
    service_name : str
        Resolved human service name.
    algorithm_role : str
        The algorithm role description.

    Returns
    -------
    str
        Combined contextual advice.
    """
    parts: List[str] = []

    # 1. Algorithm-specific context (plaintext, etc.)
    algo_ctx = _ALGORITHM_CONTEXT.get(canonical_name)
    if algo_ctx:
        parts.append(algo_ctx)

    # 2. Original KB advice (if available), re-targeted to the actual protocol
    #    so a hard-coded "… for TLS" does not appear on an SSH/IPsec service.
    if kb_advice:
        parts.append(_protocolize_advice(kb_advice, service_type, service_name))

    # 3. Service-specific remediation
    #    Highest priority: the ACTUAL process from credentialed inspection (ground
    #    truth) — it overrides the network-scan service guess, which is often wrong
    #    (e.g. a Go proxy mislabelled "Nagios NSCA"). Only when no process was
    #    inspected do we fall back to the scan-based service-name/type guidance.
    proc_advice = _process_guidance(
        host_process,
        host_runtime[0] if host_runtime else None,
        host_runtime[1] if host_runtime else None,
    )
    if proc_advice:
        parts.append(proc_advice)
        if not parts:
            return f"Review the cryptographic configuration of {service_name} and upgrade to modern, recommended algorithms."
        return "\n\n".join(parts)

    #    Priority: service-name override → service-type direct → infer from name → generic
    svc_type = service_type.lower()
    svc_lower = service_name.lower()
    remediation = None

    # 3a. Check service-name overrides first (LDAPS → OpenLDAP, RDP → GPO, etc.)
    for keyword, remed in _SERVICE_NAME_REMEDIATION.items():
        if keyword in svc_lower:
            remediation = remed
            break

    # 3b. Direct service_type lookup
    if not remediation:
        remediation = _SERVICE_REMEDIATION.get(svc_type)

    # 3c. Infer from service name when service_type has no direct match
    if not remediation:
        if any(kw in svc_lower for kw in ("ssh",)):
            remediation = _SERVICE_REMEDIATION["ssh"]
        elif any(kw in svc_lower for kw in ("mqtt",)):
            remediation = _SERVICE_REMEDIATION["mqtt"]
        elif any(kw in svc_lower for kw in ("smtp", "imap", "pop3", "xmpp", "sieve")):
            remediation = _SERVICE_REMEDIATION["starttls"]
        elif any(kw in svc_lower for kw in ("mysql", "postgres", "mariadb", "mongo",
                                             "redis", "oracle", "mssql", "cassandra",
                                             "couchdb", "elasticsearch", "cockroach",
                                             "neo4j", "arangodb")):
            remediation = _SERVICE_REMEDIATION["db_crypto"]
        elif any(kw in svc_lower for kw in ("ike", "ipsec", "vpn", "wireguard",
                                             "openvpn", "l2tp", "pptp", "tinc")):
            remediation = _SERVICE_REMEDIATION["vpn"]
        elif any(kw in svc_lower for kw in ("quic", "http/3")):
            remediation = _SERVICE_REMEDIATION["quic"]
        elif any(kw in svc_lower for kw in ("https", "http", "tls")):
            remediation = _SERVICE_REMEDIATION["tls"]
        else:
            remediation = _SERVICE_REMEDIATION.get("other")

    if remediation:
        parts.append(f"Service-specific guidance for {service_name}: {remediation}")

    if not parts:
        return f"Review the cryptographic configuration of {service_name} and upgrade to modern, recommended algorithms."

    return "\n\n".join(parts)


# ═══════════════════════════════════════════════════════════════════════════════
# § 4  CERTIFICATE CONTEXT HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

def format_cert_expiry_warning(
    days_to_expiry: Optional[int],
    is_expired: Optional[bool],
) -> Optional[str]:
    """Generate a human-readable certificate expiry warning string.

    Returns None if there's nothing noteworthy.
    """
    if is_expired:
        return "❌ EXPIRED"
    if days_to_expiry is not None:
        if days_to_expiry <= 0:
            return "❌ EXPIRED"
        if days_to_expiry <= 7:
            return f"🔴 Expires in {days_to_expiry} day{'s' if days_to_expiry != 1 else ''}"
        if days_to_expiry <= 30:
            return f"🟠 Expires in {days_to_expiry} days"
        if days_to_expiry <= 90:
            return f"🟡 Expires in {days_to_expiry} days"
    return None


def format_cert_summary(
    subject: Optional[str],
    issuer: Optional[str],
    not_after: Optional[str],
    days_to_expiry: Optional[int],
    is_expired: Optional[bool],
    is_self_signed: Optional[bool],
) -> str:
    """Build a concise certificate summary string for the finding card."""
    parts: List[str] = []

    if subject:
        parts.append(f"Subject: {subject}")
    if issuer:
        parts.append(f"Issuer: {issuer}")
    if not_after:
        parts.append(f"Expires: {not_after}")
    if is_self_signed:
        parts.append("⚠ Self-signed certificate")

    warning = format_cert_expiry_warning(days_to_expiry, is_expired)
    if warning:
        parts.append(warning)

    return " · ".join(parts) if parts else ""


# ═══════════════════════════════════════════════════════════════════════════════
# § 5  BATCH ENRICHMENT
# ═══════════════════════════════════════════════════════════════════════════════

def _override_lookup(overrides, ip, port, canonical_name):
    """Find an analyst override for a finding identity, tolerant of port type."""
    if not overrides:
        return None
    name = canonical_name or ""
    for key in (
        (ip or "", port, name),
        (ip or "", str(port) if port is not None else None, name),
    ):
        ov = overrides.get(key)
        if ov is not None:
            return ov
    return None


def enrich_finding(
    finding_data: Dict[str, Any],
    *,
    nmap_services: Optional[Dict[Tuple[str, int, str], Dict[str, str]]] = None,
    cert_details: Optional[Dict[Tuple[str, Optional[int]], Dict[str, Any]]] = None,
    host_inspection: Optional[Dict[Tuple[str, str, Optional[int]], Dict[str, Any]]] = None,
    overrides: Optional[Dict[Tuple[str, Any, str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Enrich a single finding dict with service name, role, and contextual advice.

    This is the main entry point called by the collector for each finding.

    Parameters
    ----------
    finding_data : dict
        A finding dict with keys: canonical_name, ip_address, port, protocol,
        service_type, kb_type, kb_attack, advice, etc.
    nmap_services : dict | None
        Map of (ip, port, protocol) → {service_name, service_product, service_tunnel}.
    cert_details : dict | None
        Map of (ip, port) → {subject, issuer, not_after, days_to_expiry,
        is_expired, is_self_signed}.

    Returns
    -------
    dict
        The finding_data with additional keys: service_name, algorithm_role,
        contextual_advice, and cert_* fields.
    """
    ip = finding_data.get("ip_address", "")
    port = finding_data.get("port")
    protocol = finding_data.get("protocol")
    service_type = finding_data.get("service_type", "")
    canonical_name = finding_data.get("canonical_name", "")
    kb_type = finding_data.get("kb_type")
    advice = finding_data.get("advice")

    # ── Resolve service name ──────────────────────────────────────────────
    nmap_svc = None
    nmap_product = None
    nmap_tunnel = None
    if nmap_services and port is not None and protocol:
        nmap_info = nmap_services.get((ip, port, (protocol or "tcp").lower()))
        if nmap_info:
            nmap_svc = nmap_info.get("service_name")
            nmap_product = nmap_info.get("service_product")
            nmap_tunnel = nmap_info.get("service_tunnel")

    service_name = resolve_service_name(
        port, protocol, service_type,
        nmap_service=nmap_svc,
        nmap_product=nmap_product,
        nmap_tunnel=nmap_tunnel,
    )

    # ── Resolve algorithm role ────────────────────────────────────────────
    algorithm_role = resolve_algorithm_role(
        canonical_name, kb_type, service_type,
        service_name, port, protocol,
    )

    # ── Credentialed inspection: real process/runtime (ground truth) ──────
    # Resolved once here so the advice generator can prefer the actual process
    # over the network-scan service guess; the same values are reused below.
    insp = None
    insp_process = None
    insp_runtime: Optional[Tuple[Optional[str], Optional[str]]] = None
    if host_inspection and port is not None:
        insp = host_inspection.get((ip, (protocol or "tcp").lower(), port))
        if insp:
            insp_process = insp.get("process_name")
            _rts = insp.get("runtimes") or []
            if _rts:
                insp_runtime = (_rts[0].get("name"), _rts[0].get("version"))

    # ── Generate contextual advice ────────────────────────────────────────
    contextual_advice = generate_contextual_advice(
        canonical_name, advice, service_type,
        service_name, algorithm_role,
        host_process=insp_process,
        host_runtime=insp_runtime,
    )

    # ── Certificate context ───────────────────────────────────────────────
    cert_subject = None
    cert_issuer = None
    cert_not_after = None
    cert_days_to_expiry = None
    cert_is_expired = None
    cert_is_self_signed = None
    cert_expiry_warning = None
    cert_summary = None

    if cert_details and service_type == "certificate":
        # Try exact match by (ip, port)
        cert_key = (ip, port)
        cert_info = cert_details.get(cert_key)
        if cert_info:
            cert_subject = cert_info.get("subject")
            cert_issuer = cert_info.get("issuer")
            cert_not_after = cert_info.get("not_after")
            cert_days_to_expiry = cert_info.get("days_to_expiry")
            cert_is_expired = cert_info.get("is_expired")
            cert_is_self_signed = cert_info.get("is_self_signed")
            cert_expiry_warning = format_cert_expiry_warning(
                cert_days_to_expiry, cert_is_expired
            )
            cert_summary = format_cert_summary(
                cert_subject, cert_issuer, cert_not_after,
                cert_days_to_expiry, cert_is_expired, cert_is_self_signed,
            )

    # ── Return enriched data ──────────────────────────────────────────────
    finding_data["service_name"] = service_name
    finding_data["algorithm_role"] = algorithm_role
    finding_data["contextual_advice"] = contextual_advice
    finding_data["cert_subject"] = cert_subject
    finding_data["cert_issuer"] = cert_issuer
    finding_data["cert_not_after"] = cert_not_after
    finding_data["cert_days_to_expiry"] = cert_days_to_expiry
    finding_data["cert_is_expired"] = cert_is_expired
    finding_data["cert_is_self_signed"] = cert_is_self_signed
    finding_data["cert_expiry_warning"] = cert_expiry_warning
    finding_data["cert_summary"] = cert_summary

    # ── Credentialed host-inspection context (optional) ───────────────────
    # When the optional authenticated inspection ran for this (ip, port), attach
    # the detected runtime and a reactive remediation validation: only proposes a
    # runtime upgrade when the recommended cryptographic replacement is actually
    # unsupported by the detected runtime (never for version age alone).
    finding_data["host_runtime"] = None
    finding_data["host_runtime_version"] = None
    finding_data["host_exposure"] = None
    finding_data["host_process"] = None
    finding_data["remediation_status"] = None
    finding_data["remediation_note"] = None
    if insp:
            runtimes = insp.get("runtimes") or []
            finding_data["host_exposure"] = insp.get("exposure")
            finding_data["host_process"] = insp.get("process_name")
            if runtimes:
                finding_data["host_runtime"] = runtimes[0].get("name")
                finding_data["host_runtime_version"] = runtimes[0].get("version")
            # Credentialed inspection ran for THIS service, so always state where
            # the recommended remediation stands — never leave the analyst with an
            # empty block. Lazy import keeps report_generator importable on its own.
            from host_inspection.remediation import (
                STATUS_PREREQUISITE,
                STATUS_VALIDATED,
                evaluate_remediation,
            )
            severity = (
                finding_data.get("kb_status")
                or finding_data.get("severity_raw")
                or ""
            ).strip().lower()
            rt_name = finding_data["host_runtime"]
            rt_ver = finding_data["host_runtime_version"]
            if rt_name:
                rt_label = f"{rt_name} {rt_ver}".strip() if rt_ver else rt_name
            elif finding_data["host_process"]:
                rt_label = f"process '{finding_data['host_process']}'"
            else:
                rt_label = "this service"

            if severity in ("medium", "high", "critical"):
                assessment = evaluate_remediation(canonical_name, runtimes, kb_type=kb_type)
                if assessment.status in (STATUS_VALIDATED, STATUS_PREREQUISITE):
                    finding_data["remediation_status"] = assessment.status
                    finding_data["remediation_note"] = assessment.note
                else:
                    # Weak, but not auto-validatable: no crypto runtime was
                    # identified for this service (e.g. socat), or the replacement
                    # falls outside the runtime's tracked features. Be honest —
                    # don't invent support, but don't stay silent either.
                    finding_data["remediation_status"] = "unknown"
                    finding_data["remediation_note"] = (
                        f"The recommended remediation could not be automatically "
                        f"validated for this service (detected: {rt_label}). Apply the "
                        f"recommendation above and confirm support on this runtime "
                        f"manually."
                    )
            else:
                # Acceptable / low-risk primitive — there is nothing to migrate.
                finding_data["remediation_status"] = "validated"
                finding_data["remediation_note"] = (
                    f"This algorithm is already considered acceptable, so no "
                    f"cryptographic migration is required on the detected "
                    f"runtime ({rt_label})."
                )

    # ── Analyst override (edits an automatic finding's displayed fields) ───
    ov = _override_lookup(overrides, ip, port, canonical_name)
    if ov:
        if ov.get("severity"):
            finding_data["kb_status"] = ov["severity"]
            finding_data["severity"] = ov["severity"]
        if ov.get("attack_vector"):
            finding_data["kb_attack"] = ov["attack_vector"]
        if ov.get("recommendation"):
            finding_data["contextual_advice"] = ov["recommendation"]
        if ov.get("algorithm_role"):
            finding_data["algorithm_role"] = ov["algorithm_role"]
        finding_data["is_overridden"] = True

    return finding_data
