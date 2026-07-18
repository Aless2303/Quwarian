"""Extraction engine: reads raw crypto data from all Discovery DB analysis tables.

For a given scan_id, queries the 9 analysis result tables via the existing
Database class and returns a consolidated ``ScanCryptoData`` object that
downstream modules (normalizer, parser, lookup) consume.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

import sys
import os

# Allow importing discovery_module when running from project root.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from discovery_module.db import Database  # noqa: E402


@dataclass
class ScanCryptoData:
    """Container for all crypto-relevant data extracted from one scan."""

    scan_id: str
    hosts: List[Dict[str, Any]] = field(default_factory=list)
    ports: List[Dict[str, Any]] = field(default_factory=list)
    ssh_results: List[Dict[str, Any]] = field(default_factory=list)
    tls_results: List[Dict[str, Any]] = field(default_factory=list)
    starttls_results: List[Dict[str, Any]] = field(default_factory=list)
    db_crypto_results: List[Dict[str, Any]] = field(default_factory=list)
    vpn_results: List[Dict[str, Any]] = field(default_factory=list)
    quic_results: List[Dict[str, Any]] = field(default_factory=list)
    mqtt_results: List[Dict[str, Any]] = field(default_factory=list)
    other_services_results: List[Dict[str, Any]] = field(default_factory=list)
    smb_results: List[Dict[str, Any]] = field(default_factory=list)
    certificate_results: List[Dict[str, Any]] = field(default_factory=list)


def extract_scan_crypto_data(db: Database, scan_id: str) -> ScanCryptoData:
    """Extract all crypto-relevant data for *scan_id* from the database.

    Returns a :class:`ScanCryptoData` with lists of dicts for every analysis
    table.  Only successful / relevant rows are returned (the DB list_*
    functions already filter where appropriate).
    """
    data = ScanCryptoData(scan_id=scan_id)

    # Context: hosts + ports (needed to map host_id → IP, port_id → port)
    data.hosts = db.list_hosts(scan_id)
    data.ports = db.list_ports(scan_id)

    # 9 analysis tables
    data.ssh_results = db.list_ssh_results(scan_id)
    data.tls_results = db.list_tls_results(scan_id)
    data.starttls_results = db.list_starttls_results(scan_id)
    data.db_crypto_results = db.list_db_crypto_results(scan_id)
    data.vpn_results = db.list_vpn_results(scan_id)
    data.quic_results = db.list_quic_results(scan_id)
    data.mqtt_results = db.list_mqtt_results(scan_id)
    data.other_services_results = db.list_other_services_results(scan_id)
    data.smb_results = db.list_smb_results(scan_id)
    data.certificate_results = db.list_certificate_results(scan_id)

    return data


def build_host_lookup(data: ScanCryptoData) -> Dict[str, str]:
    """Return a mapping ``{host_id: ip_address}`` for easy lookups."""
    return {h["id"]: h["ip_address"] for h in data.hosts}
