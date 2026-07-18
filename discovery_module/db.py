from __future__ import annotations

from dataclasses import dataclass
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import uuid
from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import urlparse

from .cache import CacheBackend, cache_from_env

try:  # pragma: no cover - optional dependency
    import psycopg
    from psycopg.types.json import Json
except Exception:  # pragma: no cover - optional dependency
    psycopg = None  # type: ignore[assignment]
    Json = None  # type: ignore[assignment]


@dataclass
class DatabaseConfig:
    dsn: Optional[str] = None
    sqlite_path: Optional[str] = None
    retry_attempts: int = 3
    retry_backoff: float = 0.5
    retry_max_backoff: float = 4.0


class Database:
    def __init__(self, config: DatabaseConfig, *, cache: Optional[CacheBackend] = None) -> None:
        self.config = config
        self.backend = "postgres" if config.dsn else "sqlite"
        self.cache = cache
        self.retry_attempts = max(1, config.retry_attempts)
        self.retry_backoff = max(0.0, config.retry_backoff)
        self.retry_max_backoff = max(self.retry_backoff, config.retry_max_backoff)
        if self.backend == "postgres":
            if psycopg is None:
                raise RuntimeError("psycopg is required for PostgreSQL usage")
            self.conn = psycopg.connect(config.dsn)
            self.conn.autocommit = True
        else:
            sqlite_path = config.sqlite_path or ":memory:"
            self.conn = sqlite3.connect(sqlite_path)
            self.conn.row_factory = sqlite3.Row

    def close(self) -> None:
        if self.cache:
            try:
                self.cache.close()
            except Exception:
                pass
        self.conn.close()

    @property
    def placeholder(self) -> str:
        return "%s" if self.backend == "postgres" else "?"

    def ensure_schema(self) -> None:
        uuid_type = "UUID" if self.backend == "postgres" else "TEXT"
        json_type = "JSONB" if self.backend == "postgres" else "TEXT"
        timestamp_type = "TIMESTAMPTZ" if self.backend == "postgres" else "TEXT"

        statements = [
            f"""
            CREATE TABLE IF NOT EXISTS discovery_scan (
                id {uuid_type} PRIMARY KEY,
                created_at {timestamp_type},
                target_input TEXT,
                scope_note TEXT,
                tcp_scan_timeout REAL,
                tcp_scan_workers INTEGER,
                udp_scan_timeout REAL,
                udp_scan_retries INTEGER,
                aggressive_udp BOOLEAN,
                phantom_check BOOLEAN,
                tcp_open_count INTEGER,
                udp_open_count INTEGER,
                tcp_closed_count INTEGER,
                udp_no_response_count INTEGER,
                status TEXT,
                kb_filename TEXT
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS discovery_host (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                ip_address TEXT NOT NULL,
                hostname TEXT,
                alive BOOLEAN,
                first_seen_at {timestamp_type},
                last_seen_at {timestamp_type},
                UNIQUE (scan_id, ip_address)
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS discovery_port (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                protocol TEXT NOT NULL,
                port INTEGER NOT NULL,
                status TEXT NOT NULL,
                response_ms REAL,
                UNIQUE (scan_id, host_id, protocol, port)
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS discovery_service_banner (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                port_id {uuid_type} NOT NULL,
                protocol TEXT NOT NULL,
                service_hint TEXT,
                banner TEXT,
                captured_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS discovery_phantom (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                phantom_detected BOOLEAN,
                details TEXT
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS ssh_analysis_result (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                port_id {uuid_type} NOT NULL,
                success BOOLEAN,
                banner TEXT,
                host_key_type TEXT,
                host_key_fingerprint TEXT,
                raw_host_key TEXT,
                kex_algorithms {json_type},
                host_key_algorithms {json_type},
                ciphers_c2s {json_type},
                ciphers_s2c {json_type},
                macs_c2s {json_type},
                macs_s2c {json_type},
                compression_c2s {json_type},
                compression_s2c {json_type},
                error TEXT,
                captured_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS tls_analysis_result (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                port_id {uuid_type} NOT NULL,
                success BOOLEAN,
                tls_version TEXT,
                cipher_name TEXT,
                cipher_bits INTEGER,
                alpn TEXT,
                sni TEXT,
                cert_pem TEXT,
                cert_sha256 TEXT,
                error TEXT,
                captured_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS starttls_analysis_result (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                port_id {uuid_type} NOT NULL,
                service TEXT,
                success BOOLEAN,
                tls_version TEXT,
                cipher_name TEXT,
                cipher_bits INTEGER,
                alpn TEXT,
                sni TEXT,
                cert_pem TEXT,
                cert_sha256 TEXT,
                error TEXT,
                captured_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS db_crypto_analysis_result (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                port_id {uuid_type} NOT NULL,
                service TEXT,
                success BOOLEAN,
                supports_tls BOOLEAN,
                tls_version TEXT,
                cipher_name TEXT,
                cipher_bits INTEGER,
                alpn TEXT,
                sni TEXT,
                cert_pem TEXT,
                cert_sha256 TEXT,
                error TEXT,
                captured_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS vpn_analysis_result (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                port_id {uuid_type} NOT NULL,
                service TEXT,
                protocol TEXT,
                success BOOLEAN,
                response_hex TEXT,
                metadata {json_type},
                error TEXT,
                captured_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS quic_analysis_result (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                port_id {uuid_type} NOT NULL,
                success BOOLEAN,
                versions {json_type},
                response_hex TEXT,
                error TEXT,
                captured_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS mqtt_analysis_result (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                port_id {uuid_type} NOT NULL,
                service TEXT,
                success BOOLEAN,
                tls_version TEXT,
                cipher_name TEXT,
                cipher_bits INTEGER,
                cert_pem TEXT,
                cert_sha256 TEXT,
                connack_code INTEGER,
                response_hex TEXT,
                error TEXT,
                captured_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS other_services_result (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                port_id {uuid_type} NOT NULL,
                service TEXT,
                protocol TEXT,
                success BOOLEAN,
                tls_version TEXT,
                cipher_name TEXT,
                cipher_bits INTEGER,
                cert_pem TEXT,
                cert_sha256 TEXT,
                response_hex TEXT,
                metadata {json_type},
                error TEXT,
                captured_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS smb_analysis_result (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                port_id {uuid_type} NOT NULL,
                success BOOLEAN,
                smb1_supported BOOLEAN,
                dialects {json_type},
                signing_required BOOLEAN,
                signing_enabled BOOLEAN,
                max_dialect TEXT,
                error TEXT,
                captured_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS certificate_analysis_result (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                port_id {uuid_type} NOT NULL,
                service TEXT,
                protocol TEXT,
                source TEXT,
                cert_pem TEXT,
                cert_sha256 TEXT,
                subject TEXT,
                issuer TEXT,
                serial_number TEXT,
                not_before TEXT,
                not_after TEXT,
                signature_algorithm TEXT,
                public_key_type TEXT,
                public_key_bits INTEGER,
                san {json_type},
                metadata {json_type},
                is_self_signed BOOLEAN,
                is_expired BOOLEAN,
                days_to_expiry INTEGER,
                error TEXT,
                captured_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS topology_segment (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                cidr TEXT NOT NULL,
                host_count INTEGER,
                metadata {json_type},
                created_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS topology_node (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                ip_address TEXT NOT NULL,
                hostname TEXT,
                segment_id {uuid_type} NOT NULL,
                roles {json_type},
                metadata {json_type},
                created_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS topology_edge (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                from_node_id {uuid_type} NOT NULL,
                to_node_id {uuid_type} NOT NULL,
                edge_type TEXT,
                metadata {json_type},
                created_at {timestamp_type}
            );
            """,
            # ── Crypto Analysis findings ──────────────────────────────────
            f"""
            CREATE TABLE IF NOT EXISTS crypto_analysis_run (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                created_at {timestamp_type},
                total_algorithms INTEGER,
                unique_algorithms INTEGER,
                worst_severity TEXT,
                kb_filename TEXT
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS crypto_algorithm_finding (
                id {uuid_type} PRIMARY KEY,
                run_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                ip_address TEXT,
                port_id {uuid_type},
                service_type TEXT NOT NULL,
                canonical_name TEXT NOT NULL,
                kb_type TEXT,
                kb_status TEXT,
                kb_attack TEXT,
                in_kb BOOLEAN
            );
            """,
            # ── Nmap scan results ─────────────────────────────────────────
            f"""
            CREATE TABLE IF NOT EXISTS nmap_scan_result (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                ip_address TEXT NOT NULL,
                command_line TEXT,
                nmap_version TEXT,
                scan_duration_ms REAL,
                os_guess TEXT,
                os_matches {json_type},
                error TEXT,
                captured_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS nmap_port_result (
                id {uuid_type} PRIMARY KEY,
                nmap_scan_id {uuid_type} NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                state TEXT NOT NULL,
                service_name TEXT,
                service_product TEXT,
                service_version TEXT,
                service_extra TEXT,
                service_tunnel TEXT
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS scan_comparison (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type} NOT NULL,
                ip_address TEXT NOT NULL,
                tcp_both_open {json_type},
                tcp_only_connect {json_type},
                tcp_only_nmap {json_type},
                tcp_filtered {json_type},
                udp_open {json_type},
                udp_open_filtered {json_type},
                merged_tcp_open {json_type},
                concordance_pct REAL,
                connect_duration_ms REAL,
                nmap_duration_ms REAL,
                os_guess TEXT,
                connect_phantom BOOLEAN,
                created_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS host_inspection_run (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                host_id {uuid_type},
                ip_address TEXT NOT NULL,
                reachable BOOLEAN,
                os_name TEXT,
                os_version TEXT,
                error TEXT,
                created_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS host_inspection_service (
                id {uuid_type} PRIMARY KEY,
                run_id {uuid_type} NOT NULL,
                scan_id {uuid_type} NOT NULL,
                ip_address TEXT NOT NULL,
                port INTEGER,
                protocol TEXT,
                process_name TEXT,
                binary_path TEXT,
                exposure TEXT,
                discovered_by_network_scan BOOLEAN,
                runtimes {json_type},
                config_paths {json_type},
                notes {json_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS manual_crypto_finding (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                canonical_name TEXT NOT NULL,
                severity TEXT,
                ip_address TEXT,
                port INTEGER,
                protocol TEXT,
                service_type TEXT,
                oid TEXT,
                algorithm_role TEXT,
                attack_vector TEXT,
                recommendation TEXT,
                created_at {timestamp_type}
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS crypto_finding_override (
                id {uuid_type} PRIMARY KEY,
                scan_id {uuid_type} NOT NULL,
                ip_address TEXT,
                port INTEGER,
                canonical_name TEXT NOT NULL,
                severity TEXT,
                algorithm_role TEXT,
                attack_vector TEXT,
                recommendation TEXT,
                created_at {timestamp_type}
            );
            """,
        ]

        for statement in statements:
            self._execute(statement)

        # ── Migrations: add columns that may be missing in older schemas ──
        if self.backend == "postgres":
            migrations = [
                "ALTER TABLE certificate_analysis_result ADD COLUMN IF NOT EXISTS metadata JSONB",
                "ALTER TABLE discovery_scan ADD COLUMN IF NOT EXISTS kb_filename TEXT",
                "ALTER TABLE crypto_analysis_run ADD COLUMN IF NOT EXISTS kb_filename TEXT",
            ]
            for migration in migrations:
                self._execute(migration)

    def create_scan(
        self,
        *,
        target_input: str,
        scope_note: Optional[str] = None,
        tcp_scan_timeout: Optional[float] = None,
        tcp_scan_workers: Optional[int] = None,
        udp_scan_timeout: Optional[float] = None,
        udp_scan_retries: Optional[int] = None,
        aggressive_udp: Optional[bool] = None,
        phantom_check: Optional[bool] = None,
        status: str = "running",
        kb_filename: Optional[str] = None,
    ) -> str:
        scan_id = self._new_id()
        self._execute(
            """
            INSERT INTO discovery_scan (
                id, created_at, target_input, scope_note,
                tcp_scan_timeout, tcp_scan_workers, udp_scan_timeout, udp_scan_retries,
                aggressive_udp, phantom_check, status, kb_filename
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 12)
            ),
            (
                scan_id,
                self._now_value(),
                target_input,
                scope_note,
                tcp_scan_timeout,
                tcp_scan_workers,
                udp_scan_timeout,
                udp_scan_retries,
                aggressive_udp,
                phantom_check,
                status,
                kb_filename,
            ),
        )
        return scan_id

    def update_scan_stats(
        self,
        scan_id: str,
        *,
        tcp_open_count: Optional[int] = None,
        udp_open_count: Optional[int] = None,
        tcp_closed_count: Optional[int] = None,
        udp_no_response_count: Optional[int] = None,
        status: Optional[str] = None,
    ) -> None:
        fields: Dict[str, Any] = {}
        if tcp_open_count is not None:
            fields["tcp_open_count"] = tcp_open_count
        if udp_open_count is not None:
            fields["udp_open_count"] = udp_open_count
        if tcp_closed_count is not None:
            fields["tcp_closed_count"] = tcp_closed_count
        if udp_no_response_count is not None:
            fields["udp_no_response_count"] = udp_no_response_count
        if status is not None:
            fields["status"] = status
        if not fields:
            return
        assignments = ", ".join(f"{key} = {self.placeholder}" for key in fields)
        params = list(fields.values()) + [scan_id]
        self._execute(
            f"UPDATE discovery_scan SET {assignments} WHERE id = {self.placeholder}",
            params,
        )

    def increment_scan_stats(
        self,
        scan_id: str,
        *,
        tcp_open_delta: int = 0,
        udp_open_delta: int = 0,
    ) -> None:
        """Atomically increment port counters — safe for parallel Celery workers.

        Uses ``COALESCE(field, 0) + delta`` so it works even when the column
        is still NULL (scan just created, no stats written yet).
        """
        if tcp_open_delta == 0 and udp_open_delta == 0:
            return
        parts = []
        params: list = []
        if tcp_open_delta:
            parts.append(f"tcp_open_count = COALESCE(tcp_open_count, 0) + {self.placeholder}")
            params.append(tcp_open_delta)
        if udp_open_delta:
            parts.append(f"udp_open_count = COALESCE(udp_open_count, 0) + {self.placeholder}")
            params.append(udp_open_delta)
        params.append(scan_id)
        self._execute(
            f"UPDATE discovery_scan SET {', '.join(parts)} WHERE id = {self.placeholder}",
            params,
        )

    def upsert_host(
        self,
        *,
        scan_id: str,
        ip_address: str,
        hostname: Optional[str],
        alive: bool,
    ) -> str:
        host_id = self._new_id()
        self._execute(
            """
            INSERT INTO discovery_host (
                id, scan_id, ip_address, hostname, alive, first_seen_at, last_seen_at
            ) VALUES ({})
            ON CONFLICT (scan_id, ip_address)
            DO UPDATE SET
                hostname = excluded.hostname,
                alive = excluded.alive,
                last_seen_at = excluded.last_seen_at
            """.format(
                ", ".join([self.placeholder] * 7)
            ),
            (
                host_id,
                scan_id,
                ip_address,
                hostname,
                alive,
                self._now_value(),
                self._now_value(),
            ),
        )
        existing = self._fetchone(
            f"SELECT id FROM discovery_host WHERE scan_id = {self.placeholder} AND ip_address = {self.placeholder}",
            (scan_id, ip_address),
        )
        return existing[0]

    def upsert_port(
        self,
        *,
        scan_id: str,
        host_id: str,
        protocol: str,
        port: int,
        status: str,
        response_ms: Optional[float] = None,
    ) -> str:
        port_id = self._new_id()
        self._execute(
            """
            INSERT INTO discovery_port (
                id, scan_id, host_id, protocol, port, status, response_ms
            ) VALUES ({})
            ON CONFLICT (scan_id, host_id, protocol, port)
            DO UPDATE SET
                status = excluded.status,
                response_ms = excluded.response_ms
            """.format(
                ", ".join([self.placeholder] * 7)
            ),
            (
                port_id,
                scan_id,
                host_id,
                protocol,
                port,
                status,
                response_ms,
            ),
        )
        existing = self._fetchone(
            f"""
            SELECT id FROM discovery_port
            WHERE scan_id = {self.placeholder} AND host_id = {self.placeholder}
            AND protocol = {self.placeholder} AND port = {self.placeholder}
            """,
            (scan_id, host_id, protocol, port),
        )
        return existing[0]

    def insert_banner(
        self,
        *,
        scan_id: str,
        host_id: str,
        port_id: str,
        protocol: str,
        service_hint: Optional[str],
        banner: str,
    ) -> str:
        # PostgreSQL text columns cannot contain NUL (0x00) bytes.
        # Raw SSH KEX / binary banners may include them → strip.
        banner = banner.replace("\x00", "")
        banner_id = self._new_id()
        self._execute(
            """
            INSERT INTO discovery_service_banner (
                id, scan_id, host_id, port_id, protocol, service_hint, banner, captured_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 8)
            ),
            (
                banner_id,
                scan_id,
                host_id,
                port_id,
                protocol,
                service_hint,
                banner,
                self._now_value(),
            ),
        )
        return banner_id

    def insert_phantom(
        self,
        *,
        scan_id: str,
        host_id: str,
        phantom_detected: bool,
        details: Optional[str],
    ) -> str:
        phantom_id = self._new_id()
        self._execute(
            """
            INSERT INTO discovery_phantom (
                id, scan_id, host_id, phantom_detected, details
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 5)
            ),
            (
                phantom_id,
                scan_id,
                host_id,
                phantom_detected,
                details,
            ),
        )
        return phantom_id

    def insert_ssh_analysis(
        self,
        *,
        scan_id: str,
        host_id: str,
        port_id: str,
        success: bool,
        banner: Optional[str],
        host_key_type: Optional[str],
        host_key_fingerprint: Optional[str],
        raw_host_key: Optional[str],
        kex_algorithms: Sequence[str],
        host_key_algorithms: Sequence[str],
        ciphers_c2s: Sequence[str],
        ciphers_s2c: Sequence[str],
        macs_c2s: Sequence[str],
        macs_s2c: Sequence[str],
        compression_c2s: Sequence[str],
        compression_s2c: Sequence[str],
        error: Optional[str],
    ) -> str:
        analysis_id = self._new_id()
        payloads = {
            "kex_algorithms": list(kex_algorithms),
            "host_key_algorithms": list(host_key_algorithms),
            "ciphers_c2s": list(ciphers_c2s),
            "ciphers_s2c": list(ciphers_s2c),
            "macs_c2s": list(macs_c2s),
            "macs_s2c": list(macs_s2c),
            "compression_c2s": list(compression_c2s),
            "compression_s2c": list(compression_s2c),
        }
        values = [
            analysis_id,
            scan_id,
            host_id,
            port_id,
            success,
            banner,
            host_key_type,
            host_key_fingerprint,
            raw_host_key,
        ]
        json_values = [self._json_value(payloads[key]) for key in payloads]
        values.extend(json_values)
        values.extend([error, self._now_value()])

        self._execute(
            """
            INSERT INTO ssh_analysis_result (
                id, scan_id, host_id, port_id, success, banner, host_key_type,
                host_key_fingerprint, raw_host_key, kex_algorithms, host_key_algorithms,
                ciphers_c2s, ciphers_s2c, macs_c2s, macs_s2c, compression_c2s,
                compression_s2c, error, captured_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 19)
            ),
            values,
        )
        return analysis_id

    def insert_tls_analysis(
        self,
        *,
        scan_id: str,
        host_id: str,
        port_id: str,
        success: bool,
        tls_version: Optional[str],
        cipher_name: Optional[str],
        cipher_bits: Optional[int],
        alpn: Optional[str],
        sni: Optional[str],
        cert_pem: Optional[str],
        cert_sha256: Optional[str],
        error: Optional[str],
    ) -> str:
        analysis_id = self._new_id()
        self._execute(
            """
            INSERT INTO tls_analysis_result (
                id, scan_id, host_id, port_id, success, tls_version, cipher_name,
                cipher_bits, alpn, sni, cert_pem, cert_sha256, error, captured_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 14)
            ),
            (
                analysis_id,
                scan_id,
                host_id,
                port_id,
                success,
                tls_version,
                cipher_name,
                cipher_bits,
                alpn,
                sni,
                cert_pem,
                cert_sha256,
                error,
                self._now_value(),
            ),
        )
        return analysis_id

    def insert_starttls_analysis(
        self,
        *,
        scan_id: str,
        host_id: str,
        port_id: str,
        service: Optional[str],
        success: bool,
        tls_version: Optional[str],
        cipher_name: Optional[str],
        cipher_bits: Optional[int],
        alpn: Optional[str],
        sni: Optional[str],
        cert_pem: Optional[str],
        cert_sha256: Optional[str],
        error: Optional[str],
    ) -> str:
        analysis_id = self._new_id()
        self._execute(
            """
            INSERT INTO starttls_analysis_result (
                id, scan_id, host_id, port_id, service, success, tls_version, cipher_name,
                cipher_bits, alpn, sni, cert_pem, cert_sha256, error, captured_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 15)
            ),
            (
                analysis_id,
                scan_id,
                host_id,
                port_id,
                service,
                success,
                tls_version,
                cipher_name,
                cipher_bits,
                alpn,
                sni,
                cert_pem,
                cert_sha256,
                error,
                self._now_value(),
            ),
        )
        return analysis_id

    def insert_db_crypto_analysis(
        self,
        *,
        scan_id: str,
        host_id: str,
        port_id: str,
        service: Optional[str],
        success: bool,
        supports_tls: Optional[bool],
        tls_version: Optional[str],
        cipher_name: Optional[str],
        cipher_bits: Optional[int],
        alpn: Optional[str],
        sni: Optional[str],
        cert_pem: Optional[str],
        cert_sha256: Optional[str],
        error: Optional[str],
    ) -> str:
        analysis_id = self._new_id()
        self._execute(
            """
            INSERT INTO db_crypto_analysis_result (
                id, scan_id, host_id, port_id, service, success, supports_tls, tls_version,
                cipher_name, cipher_bits, alpn, sni, cert_pem, cert_sha256, error, captured_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 16)
            ),
            (
                analysis_id,
                scan_id,
                host_id,
                port_id,
                service,
                success,
                supports_tls,
                tls_version,
                cipher_name,
                cipher_bits,
                alpn,
                sni,
                cert_pem,
                cert_sha256,
                error,
                self._now_value(),
            ),
        )
        return analysis_id

    def insert_vpn_analysis(
        self,
        *,
        scan_id: str,
        host_id: str,
        port_id: str,
        service: Optional[str],
        protocol: str,
        success: bool,
        response_hex: Optional[str],
        metadata: Optional[Dict[str, Any]],
        error: Optional[str],
    ) -> str:
        analysis_id = self._new_id()
        self._execute(
            """
            INSERT INTO vpn_analysis_result (
                id, scan_id, host_id, port_id, service, protocol, success,
                response_hex, metadata, error, captured_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 11)
            ),
            (
                analysis_id,
                scan_id,
                host_id,
                port_id,
                service,
                protocol,
                success,
                response_hex,
                self._json_value(metadata or {}),
                error,
                self._now_value(),
            ),
        )
        return analysis_id

    def insert_quic_analysis(
        self,
        *,
        scan_id: str,
        host_id: str,
        port_id: str,
        success: bool,
        versions: Sequence[str],
        response_hex: Optional[str],
        error: Optional[str],
    ) -> str:
        analysis_id = self._new_id()
        self._execute(
            """
            INSERT INTO quic_analysis_result (
                id, scan_id, host_id, port_id, success, versions, response_hex, error, captured_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 9)
            ),
            (
                analysis_id,
                scan_id,
                host_id,
                port_id,
                success,
                self._json_value(list(versions)),
                response_hex,
                error,
                self._now_value(),
            ),
        )
        return analysis_id

    def insert_mqtt_analysis(
        self,
        *,
        scan_id: str,
        host_id: str,
        port_id: str,
        service: Optional[str],
        success: bool,
        tls_version: Optional[str],
        cipher_name: Optional[str],
        cipher_bits: Optional[int],
        cert_pem: Optional[str],
        cert_sha256: Optional[str],
        connack_code: Optional[int],
        response_hex: Optional[str],
        error: Optional[str],
    ) -> str:
        analysis_id = self._new_id()
        self._execute(
            """
            INSERT INTO mqtt_analysis_result (
                id, scan_id, host_id, port_id, service, success, tls_version,
                cipher_name, cipher_bits, cert_pem, cert_sha256, connack_code,
                response_hex, error, captured_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 15)
            ),
            (
                analysis_id,
                scan_id,
                host_id,
                port_id,
                service,
                success,
                tls_version,
                cipher_name,
                cipher_bits,
                cert_pem,
                cert_sha256,
                connack_code,
                response_hex,
                error,
                self._now_value(),
            ),
        )
        return analysis_id

    def insert_other_service(
        self,
        *,
        scan_id: str,
        host_id: str,
        port_id: str,
        service: Optional[str],
        protocol: str,
        success: bool,
        tls_version: Optional[str],
        cipher_name: Optional[str],
        cipher_bits: Optional[int],
        cert_pem: Optional[str],
        cert_sha256: Optional[str],
        response_hex: Optional[str],
        metadata: Optional[Dict[str, Any]],
        error: Optional[str],
    ) -> str:
        analysis_id = self._new_id()
        self._execute(
            """
            INSERT INTO other_services_result (
                id, scan_id, host_id, port_id, service, protocol, success,
                tls_version, cipher_name, cipher_bits, cert_pem, cert_sha256,
                response_hex, metadata, error, captured_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 16)
            ),
            (
                analysis_id,
                scan_id,
                host_id,
                port_id,
                service,
                protocol,
                success,
                tls_version,
                cipher_name,
                cipher_bits,
                cert_pem,
                cert_sha256,
                response_hex,
                self._json_value(metadata or {}),
                error,
                self._now_value(),
            ),
        )
        return analysis_id

    def insert_smb_analysis(
        self,
        *,
        scan_id: str,
        host_id: str,
        port_id: str,
        success: bool,
        smb1_supported: bool,
        dialects: List[Any],
        signing_required: bool,
        signing_enabled: bool,
        max_dialect: Optional[str],
        error: Optional[str],
    ) -> str:
        analysis_id = self._new_id()
        self._execute(
            """
            INSERT INTO smb_analysis_result (
                id, scan_id, host_id, port_id, success, smb1_supported,
                dialects, signing_required, signing_enabled, max_dialect,
                error, captured_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 12)
            ),
            (
                analysis_id,
                scan_id,
                host_id,
                port_id,
                success,
                smb1_supported,
                self._json_value(dialects),
                signing_required,
                signing_enabled,
                max_dialect,
                error,
                self._now_value(),
            ),
        )
        return analysis_id

    def list_smb_results(self, scan_id: str) -> List[Dict[str, Any]]:
        cache_key = f"db:list_smb_results:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT host_id, port_id, success, smb1_supported,
                           dialects, signing_required, signing_enabled,
                           max_dialect, error
                    FROM smb_analysis_result
                    WHERE scan_id = {}
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "host_id": str(row[0]),
                        "port_id": str(row[1]),
                        "success": row[2],
                        "smb1_supported": row[3],
                        "dialects": self._normalize_json_payload(row[4]),
                        "signing_required": row[5],
                        "signing_enabled": row[6],
                        "max_dialect": row[7],
                        "error": row[8],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def insert_host_inspection_run(
        self,
        *,
        scan_id: str,
        ip_address: str,
        reachable: bool,
        host_id: Optional[str] = None,
        os_name: Optional[str] = None,
        os_version: Optional[str] = None,
        error: Optional[str] = None,
    ) -> str:
        """Persist one credentialed host-inspection run and return its id."""
        run_id = self._new_id()
        self._execute(
            """
            INSERT INTO host_inspection_run (
                id, scan_id, host_id, ip_address, reachable,
                os_name, os_version, error, created_at
            ) VALUES ({})
            """.format(", ".join([self.placeholder] * 9)),
            (
                run_id,
                scan_id,
                host_id,
                ip_address,
                reachable,
                os_name,
                os_version,
                error,
                self._now_value(),
            ),
        )
        return run_id

    def insert_host_inspection_service(
        self,
        *,
        run_id: str,
        scan_id: str,
        ip_address: str,
        port: Optional[int],
        protocol: Optional[str],
        process_name: Optional[str],
        binary_path: Optional[str],
        exposure: Optional[str],
        discovered_by_network_scan: Optional[bool],
        runtimes: Any,
        config_paths: Any,
        notes: Any,
    ) -> str:
        """Persist one inspected listening service for a host-inspection run."""
        service_id = self._new_id()
        self._execute(
            """
            INSERT INTO host_inspection_service (
                id, run_id, scan_id, ip_address, port, protocol,
                process_name, binary_path, exposure,
                discovered_by_network_scan, runtimes, config_paths, notes
            ) VALUES ({})
            """.format(", ".join([self.placeholder] * 13)),
            (
                service_id,
                run_id,
                scan_id,
                ip_address,
                port,
                protocol,
                process_name,
                binary_path,
                exposure,
                discovered_by_network_scan,
                self._json_value(runtimes),
                self._json_value(config_paths),
                self._json_value(notes),
            ),
        )
        return service_id

    def list_host_inspection_services(self, scan_id: str) -> List[Dict[str, Any]]:
        """Return all inspected services for a scan (used for report enrichment).

        Keyed downstream by (ip_address, protocol, port) to attach
        credentialed runtime/version context to crypto findings.
        """
        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT ip_address, port, protocol, process_name, binary_path,
                           exposure, discovered_by_network_scan,
                           runtimes, config_paths, notes
                    FROM host_inspection_service
                    WHERE scan_id = {}
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "ip_address": row[0],
                        "port": row[1],
                        "protocol": row[2],
                        "process_name": row[3],
                        "binary_path": row[4],
                        "exposure": row[5],
                        "discovered_by_network_scan": row[6],
                        "runtimes": self._normalize_json_payload(row[7]),
                        "config_paths": self._normalize_json_payload(row[8]),
                        "notes": self._normalize_json_payload(row[9]),
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        return self._run_with_retry(action)

    def list_host_inspection_runs(self, scan_id: str) -> List[Dict[str, Any]]:
        """Return all host-inspection run metadata rows for a scan."""
        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT id, ip_address, reachable, os_name, os_version, error
                    FROM host_inspection_run
                    WHERE scan_id = {}
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "id": str(row[0]),
                        "ip_address": row[1],
                        "reachable": row[2],
                        "os_name": row[3],
                        "os_version": row[4],
                        "error": row[5],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        return self._run_with_retry(action)

    def insert_manual_finding(
        self,
        *,
        scan_id: str,
        canonical_name: str,
        severity: Optional[str] = None,
        ip_address: Optional[str] = None,
        port: Optional[int] = None,
        protocol: Optional[str] = None,
        service_type: Optional[str] = None,
        oid: Optional[str] = None,
        algorithm_role: Optional[str] = None,
        attack_vector: Optional[str] = None,
        recommendation: Optional[str] = None,
    ) -> str:
        """Persist one analyst-entered (manual) crypto finding and return its id."""
        finding_id = self._new_id()
        self._execute(
            """
            INSERT INTO manual_crypto_finding (
                id, scan_id, canonical_name, severity, ip_address, port, protocol,
                service_type, oid, algorithm_role, attack_vector, recommendation,
                created_at
            ) VALUES ({})
            """.format(", ".join([self.placeholder] * 13)),
            (
                finding_id, scan_id, canonical_name, severity, ip_address, port,
                protocol, service_type, oid, algorithm_role, attack_vector,
                recommendation, self._now_value(),
            ),
        )
        return finding_id

    def list_manual_findings(self, scan_id: str) -> List[Dict[str, Any]]:
        """Return all analyst-entered manual findings for a scan."""
        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT id, canonical_name, severity, ip_address, port, protocol,
                           service_type, oid, algorithm_role, attack_vector, recommendation
                    FROM manual_crypto_finding
                    WHERE scan_id = {}
                    ORDER BY created_at
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "id": str(row[0]),
                        "canonical_name": row[1],
                        "severity": row[2],
                        "ip_address": row[3],
                        "port": row[4],
                        "protocol": row[5],
                        "service_type": row[6],
                        "oid": row[7],
                        "algorithm_role": row[8],
                        "attack_vector": row[9],
                        "recommendation": row[10],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        return self._run_with_retry(action)

    def update_manual_finding(
        self,
        finding_id: str,
        *,
        canonical_name: Optional[str] = None,
        severity: Optional[str] = None,
        ip_address: Optional[str] = None,
        port: Optional[int] = None,
        protocol: Optional[str] = None,
        service_type: Optional[str] = None,
        oid: Optional[str] = None,
        algorithm_role: Optional[str] = None,
        attack_vector: Optional[str] = None,
        recommendation: Optional[str] = None,
    ) -> None:
        """Update editable fields of one manual finding.

        Only fields passed as non-None are written, so a partial edit (e.g. just
        the recommendation text) leaves the other columns untouched.
        """
        columns = {
            "canonical_name": canonical_name,
            "severity": severity,
            "ip_address": ip_address,
            "port": port,
            "protocol": protocol,
            "service_type": service_type,
            "oid": oid,
            "algorithm_role": algorithm_role,
            "attack_vector": attack_vector,
            "recommendation": recommendation,
        }
        updates = {k: v for k, v in columns.items() if v is not None}
        if not updates:
            return
        set_clause = ", ".join(f"{col} = {self.placeholder}" for col in updates)
        params = list(updates.values()) + [finding_id]
        self._execute(
            "UPDATE manual_crypto_finding SET {} WHERE id = {}".format(
                set_clause, self.placeholder
            ),
            tuple(params),
        )

    def delete_manual_finding(self, finding_id: str) -> None:
        """Delete one manual finding by id."""
        self._execute(
            "DELETE FROM manual_crypto_finding WHERE id = {}".format(self.placeholder),
            (finding_id,),
        )

    # ── Analyst overrides for automatically-detected findings ─────────────
    # An override edits the displayed text/severity of an automatic finding
    # without altering the raw scan data. It is keyed by the finding identity
    # (ip, port, canonical_name) within a scan, and applied at enrichment time.

    def _override_key(self, ip_address, port, canonical_name):
        return (ip_address or "", port, canonical_name or "")

    def upsert_finding_override(
        self,
        *,
        scan_id: str,
        canonical_name: str,
        ip_address: Optional[str] = None,
        port: Optional[int] = None,
        severity: Optional[str] = None,
        algorithm_role: Optional[str] = None,
        attack_vector: Optional[str] = None,
        recommendation: Optional[str] = None,
    ) -> str:
        """Create or replace the override for one automatic finding identity."""
        # Replace any existing override for the same identity (manual upsert so
        # it works identically on SQLite and PostgreSQL).
        self._execute(
            """
            DELETE FROM crypto_finding_override
            WHERE scan_id = {p} AND canonical_name = {p}
              AND COALESCE(ip_address,'') = COALESCE({p},'')
              AND COALESCE(port,-1) = COALESCE({p},-1)
            """.format(p=self.placeholder),
            (scan_id, canonical_name, ip_address, port),
        )
        override_id = self._new_id()
        self._execute(
            """
            INSERT INTO crypto_finding_override (
                id, scan_id, ip_address, port, canonical_name, severity,
                algorithm_role, attack_vector, recommendation, created_at
            ) VALUES ({})
            """.format(", ".join([self.placeholder] * 10)),
            (
                override_id, scan_id, ip_address, port, canonical_name, severity,
                algorithm_role, attack_vector, recommendation, self._now_value(),
            ),
        )
        return override_id

    def list_finding_overrides(self, scan_id: str) -> List[Dict[str, Any]]:
        """Return all analyst overrides for a scan."""
        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT id, ip_address, port, canonical_name, severity,
                           algorithm_role, attack_vector, recommendation
                    FROM crypto_finding_override WHERE scan_id = {}
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "id": str(row[0]),
                        "ip_address": row[1],
                        "port": row[2],
                        "canonical_name": row[3],
                        "severity": row[4],
                        "algorithm_role": row[5],
                        "attack_vector": row[6],
                        "recommendation": row[7],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        return self._run_with_retry(action)

    def delete_finding_override(self, override_id: str) -> None:
        """Delete one finding override by id."""
        self._execute(
            "DELETE FROM crypto_finding_override WHERE id = {}".format(self.placeholder),
            (override_id,),
        )

    def insert_certificate_analysis(
        self,
        *,
        scan_id: str,
        host_id: str,
        port_id: str,
        service: Optional[str],
        protocol: str,
        source: str,
        cert_pem: Optional[str],
        cert_sha256: Optional[str],
        subject: Optional[str],
        issuer: Optional[str],
        serial_number: Optional[str],
        not_before: Optional[str],
        not_after: Optional[str],
        signature_algorithm: Optional[str],
        public_key_type: Optional[str],
        public_key_bits: Optional[int],
        san: Optional[Sequence[str]],
        metadata: Optional[Dict[str, Any]],
        is_self_signed: Optional[bool],
        is_expired: Optional[bool],
        days_to_expiry: Optional[int],
        error: Optional[str],
    ) -> str:
        analysis_id = self._new_id()
        self._execute(
            """
            INSERT INTO certificate_analysis_result (
                id, scan_id, host_id, port_id, service, protocol, source,
                cert_pem, cert_sha256, subject, issuer, serial_number,
                not_before, not_after, signature_algorithm, public_key_type,
                public_key_bits, san, metadata, is_self_signed, is_expired, days_to_expiry,
                error, captured_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 24)
            ),
            (
                analysis_id,
                scan_id,
                host_id,
                port_id,
                service,
                protocol,
                source,
                cert_pem,
                cert_sha256,
                subject,
                issuer,
                serial_number,
                not_before,
                not_after,
                signature_algorithm,
                public_key_type,
                public_key_bits,
                self._json_value(list(san or [])),
                self._json_value(metadata or {}),
                is_self_signed,
                is_expired,
                days_to_expiry,
                error,
                self._now_value(),
            ),
        )
        return analysis_id

    def insert_topology_segment(
        self,
        *,
        scan_id: str,
        cidr: str,
        host_count: int,
        metadata: Optional[Dict[str, Any]],
    ) -> str:
        segment_id = self._new_id()
        self._execute(
            """
            INSERT INTO topology_segment (
                id, scan_id, cidr, host_count, metadata, created_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 6)
            ),
            (
                segment_id,
                scan_id,
                cidr,
                host_count,
                self._json_value(metadata or {}),
                self._now_value(),
            ),
        )
        return segment_id

    def insert_topology_node(
        self,
        *,
        scan_id: str,
        host_id: str,
        ip_address: str,
        hostname: Optional[str],
        segment_id: str,
        roles: Sequence[str],
        metadata: Optional[Dict[str, Any]],
    ) -> str:
        node_id = self._new_id()
        self._execute(
            """
            INSERT INTO topology_node (
                id, scan_id, host_id, ip_address, hostname, segment_id, roles, metadata, created_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 9)
            ),
            (
                node_id,
                scan_id,
                host_id,
                ip_address,
                hostname,
                segment_id,
                self._json_value(list(roles)),
                self._json_value(metadata or {}),
                self._now_value(),
            ),
        )
        return node_id

    def insert_topology_edge(
        self,
        *,
        scan_id: str,
        from_node_id: str,
        to_node_id: str,
        edge_type: str,
        metadata: Optional[Dict[str, Any]],
    ) -> str:
        edge_id = self._new_id()
        self._execute(
            """
            INSERT INTO topology_edge (
                id, scan_id, from_node_id, to_node_id, edge_type, metadata, created_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 7)
            ),
            (
                edge_id,
                scan_id,
                from_node_id,
                to_node_id,
                edge_type,
                self._json_value(metadata or {}),
                self._now_value(),
            ),
        )
        return edge_id

    def get_latest_scan_id(self) -> Optional[str]:
        row = self._fetchone(
            """
            SELECT id FROM discovery_scan ORDER BY created_at DESC LIMIT 1
            """,
            (),
        )
        return row[0] if row else None

    # ------------------------------------------------------------------
    # Scan listing helpers (used by CLI)
    # ------------------------------------------------------------------

    def list_scans(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Return the most recent scans, newest first."""
        cursor = self.conn.cursor()
        try:
            cursor.execute(
                f"""
                SELECT id, created_at, target_input, scope_note, status,
                       tcp_open_count, udp_open_count, kb_filename
                FROM discovery_scan
                ORDER BY created_at DESC
                LIMIT {self.placeholder}
                """,
                (limit,),
            )
            cols = [d[0] for d in cursor.description]
            return [dict(zip(cols, row)) for row in cursor.fetchall()]
        finally:
            cursor.close()

    def get_scan_by_id(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """Return full metadata for a single scan."""
        cursor = self.conn.cursor()
        try:
            cursor.execute(
                f"""
                SELECT id, created_at, target_input, scope_note, status,
                       tcp_scan_timeout, tcp_scan_workers, udp_scan_timeout,
                       udp_scan_retries, aggressive_udp, phantom_check,
                       tcp_open_count, udp_open_count,
                       tcp_closed_count, udp_no_response_count,
                       kb_filename
                FROM discovery_scan
                WHERE id = {self.placeholder}
                """,
                (scan_id,),
            )
            if cursor.description is None:
                return None
            cols = [d[0] for d in cursor.description]
            row = cursor.fetchone()
            return dict(zip(cols, row)) if row else None
        finally:
            cursor.close()

    def count_hosts_alive(self, scan_id: str) -> int:
        """Return how many alive hosts are in a scan."""
        row = self._fetchone(
            f"SELECT COUNT(*) FROM discovery_host WHERE scan_id = {self.placeholder} AND alive = TRUE",
            (scan_id,),
        )
        return row[0] if row else 0

    def list_hosts(self, scan_id: str) -> List[Dict[str, Any]]:
        cache_key = f"db:list_hosts:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT id, ip_address, hostname, alive FROM discovery_host WHERE scan_id = {}
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "id": str(row[0]),
                        "ip_address": row[1],
                        "hostname": row[2],
                        "alive": row[3],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_ports(self, scan_id: str) -> List[Dict[str, Any]]:
        cache_key = f"db:list_ports:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT host_id, protocol, port, status FROM discovery_port WHERE scan_id = {}
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "host_id": str(row[0]),
                        "protocol": row[1],
                        "port": row[2],
                        "status": row[3],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_vpn_results(self, scan_id: str) -> List[Dict[str, Any]]:
        cache_key = f"db:list_vpn_results:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT host_id, port_id, service, protocol, metadata, success
                    FROM vpn_analysis_result
                    WHERE scan_id = {}
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "host_id": str(row[0]),
                        "port_id": str(row[1]) if row[1] else None,
                        "service": row[2],
                        "protocol": row[3],
                        "metadata": self._normalize_json_payload(row[4]),
                        "success": bool(row[5]),
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    # ── Query functions for Crypto Analysis Module ──

    def list_ssh_results(self, scan_id: str) -> List[Dict[str, Any]]:
        cache_key = f"db:list_ssh_results:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT host_id, port_id, success, banner, host_key_type,
                           kex_algorithms, host_key_algorithms,
                           ciphers_c2s, ciphers_s2c, macs_c2s, macs_s2c,
                           compression_c2s, compression_s2c, error
                    FROM ssh_analysis_result
                    WHERE scan_id = {} AND success = true
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "host_id": str(row[0]),
                        "port_id": str(row[1]),
                        "success": row[2],
                        "banner": row[3],
                        "host_key_type": row[4],
                        "kex_algorithms": self._normalize_json_payload(row[5]),
                        "host_key_algorithms": self._normalize_json_payload(row[6]),
                        "ciphers_c2s": self._normalize_json_payload(row[7]),
                        "ciphers_s2c": self._normalize_json_payload(row[8]),
                        "macs_c2s": self._normalize_json_payload(row[9]),
                        "macs_s2c": self._normalize_json_payload(row[10]),
                        "compression_c2s": self._normalize_json_payload(row[11]),
                        "compression_s2c": self._normalize_json_payload(row[12]),
                        "error": row[13],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_tls_results(self, scan_id: str) -> List[Dict[str, Any]]:
        cache_key = f"db:list_tls_results:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT host_id, port_id, success, tls_version,
                           cipher_name, cipher_bits, error
                    FROM tls_analysis_result
                    WHERE scan_id = {} AND success = true
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "host_id": str(row[0]),
                        "port_id": str(row[1]),
                        "success": row[2],
                        "tls_version": row[3],
                        "cipher_name": row[4],
                        "cipher_bits": row[5],
                        "error": row[6],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_starttls_results(self, scan_id: str) -> List[Dict[str, Any]]:
        cache_key = f"db:list_starttls_results:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT host_id, port_id, service, success, tls_version,
                           cipher_name, cipher_bits, error
                    FROM starttls_analysis_result
                    WHERE scan_id = {} AND success = true
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "host_id": str(row[0]),
                        "port_id": str(row[1]),
                        "service": row[2],
                        "success": row[3],
                        "tls_version": row[4],
                        "cipher_name": row[5],
                        "cipher_bits": row[6],
                        "error": row[7],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_db_crypto_results(self, scan_id: str) -> List[Dict[str, Any]]:
        cache_key = f"db:list_db_crypto_results:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT host_id, port_id, service, success, supports_tls,
                           tls_version, cipher_name, cipher_bits, error
                    FROM db_crypto_analysis_result
                    WHERE scan_id = {}
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "host_id": str(row[0]),
                        "port_id": str(row[1]),
                        "service": row[2],
                        "success": row[3],
                        "supports_tls": row[4],
                        "tls_version": row[5],
                        "cipher_name": row[6],
                        "cipher_bits": row[7],
                        "error": row[8],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_mqtt_results(self, scan_id: str) -> List[Dict[str, Any]]:
        cache_key = f"db:list_mqtt_results:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT host_id, port_id, service, success, tls_version,
                           cipher_name, cipher_bits, connack_code, error
                    FROM mqtt_analysis_result
                    WHERE scan_id = {}
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "host_id": str(row[0]),
                        "port_id": str(row[1]),
                        "service": row[2],
                        "success": row[3],
                        "tls_version": row[4],
                        "cipher_name": row[5],
                        "cipher_bits": row[6],
                        "connack_code": row[7],
                        "error": row[8],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_other_services_results(self, scan_id: str) -> List[Dict[str, Any]]:
        cache_key = f"db:list_other_services_results:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT host_id, port_id, service, protocol, success,
                           tls_version, cipher_name, cipher_bits, metadata, error
                    FROM other_services_result
                    WHERE scan_id = {}
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "host_id": str(row[0]),
                        "port_id": str(row[1]),
                        "service": row[2],
                        "protocol": row[3],
                        "success": row[4],
                        "tls_version": row[5],
                        "cipher_name": row[6],
                        "cipher_bits": row[7],
                        "metadata": self._normalize_json_payload(row[8]),
                        "error": row[9],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_quic_results(self, scan_id: str) -> List[Dict[str, Any]]:
        cache_key = f"db:list_quic_results:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT host_id, port_id, success, versions, error
                    FROM quic_analysis_result
                    WHERE scan_id = {} AND success = true
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "host_id": str(row[0]),
                        "port_id": str(row[1]),
                        "success": row[2],
                        "versions": self._normalize_json_payload(row[3]),
                        "error": row[4],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_certificate_results(self, scan_id: str) -> List[Dict[str, Any]]:
        cache_key = f"db:list_certificate_results:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT host_id, port_id, service, protocol, source,
                           subject, issuer, not_before, not_after,
                           signature_algorithm, public_key_type, public_key_bits,
                           san, metadata, is_self_signed, is_expired, days_to_expiry,
                           error
                    FROM certificate_analysis_result
                    WHERE scan_id = {}
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "host_id": str(row[0]),
                        "port_id": str(row[1]),
                        "service": row[2],
                        "protocol": row[3],
                        "source": row[4],
                        "subject": row[5],
                        "issuer": row[6],
                        "not_before": row[7],
                        "not_after": row[8],
                        "signature_algorithm": row[9],
                        "public_key_type": row[10],
                        "public_key_bits": row[11],
                        "san": self._normalize_json_payload(row[12]),
                        "metadata": self._normalize_json_payload(row[13]),
                        "is_self_signed": row[14],
                        "is_expired": row[15],
                        "days_to_expiry": row[16],
                        "error": row[17],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    # ── Crypto Analysis findings persistence ──────────────────────────────

    def insert_crypto_analysis_run(
        self,
        *,
        scan_id: str,
        total_algorithms: int,
        unique_algorithms: int,
        worst_severity: str,
        kb_filename: Optional[str] = None,
    ) -> str:
        """Insert a crypto analysis run record.  Returns the *run_id*."""
        run_id = self._new_id()
        self._execute(
            """
            INSERT INTO crypto_analysis_run (
                id, scan_id, created_at,
                total_algorithms, unique_algorithms, worst_severity,
                kb_filename
            ) VALUES ({})
            """.format(", ".join([self.placeholder] * 7)),
            (
                run_id,
                scan_id,
                self._now_value(),
                total_algorithms,
                unique_algorithms,
                worst_severity,
                kb_filename,
            ),
        )
        return run_id

    def insert_crypto_findings(self, *, run_id: str, findings: List[Any]) -> None:
        """Bulk-insert :class:`AlgorithmFinding` objects into the DB.

        Each element of *findings* must expose the attributes defined on
        ``crypto_analysis.analyzer.AlgorithmFinding``.
        """
        for f in findings:
            self._execute(
                """
                INSERT INTO crypto_algorithm_finding (
                    id, run_id, host_id, ip_address, port_id,
                    service_type, canonical_name,
                    kb_type, kb_status, kb_attack, in_kb
                ) VALUES ({})
                """.format(", ".join([self.placeholder] * 11)),
                (
                    self._new_id(),
                    run_id,
                    f.host_id,
                    f.ip_address,
                    f.port_id,
                    f.service_type,
                    f.canonical_name,
                    f.kb_type,
                    f.kb_status,
                    f.kb_attack,
                    f.in_kb,
                ),
            )

    def list_crypto_analysis_runs(self, scan_id: str) -> List[Dict[str, Any]]:
        """List all crypto analysis runs for a scan."""
        cache_key = f"db:list_crypto_analysis_runs:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT id, scan_id, created_at,
                           total_algorithms, unique_algorithms, worst_severity,
                           kb_filename
                    FROM crypto_analysis_run
                    WHERE scan_id = {}
                    ORDER BY created_at DESC
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "id": str(row[0]),
                        "scan_id": str(row[1]),
                        "created_at": row[2],
                        "total_algorithms": row[3],
                        "unique_algorithms": row[4],
                        "worst_severity": row[5],
                        "kb_filename": row[6] if len(row) > 6 else None,
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_crypto_findings(self, run_id: str) -> List[Dict[str, Any]]:
        """List all algorithm findings for a given analysis run."""
        cache_key = f"db:list_crypto_findings:{run_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT id, run_id, host_id, ip_address, port_id,
                           service_type, canonical_name,
                           kb_type, kb_status, kb_attack, in_kb
                    FROM crypto_algorithm_finding
                    WHERE run_id = {}
                    """.format(self.placeholder),
                    (run_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "id": str(row[0]),
                        "run_id": str(row[1]),
                        "host_id": str(row[2]),
                        "ip_address": row[3],
                        "port_id": str(row[4]) if row[4] else None,
                        "service_type": row[5],
                        "canonical_name": row[6],
                        "kb_type": row[7],
                        "kb_status": row[8],
                        "kb_attack": row[9],
                        "in_kb": row[10],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_crypto_findings_by_status(
        self, run_id: str, status: str
    ) -> List[Dict[str, Any]]:
        """List findings filtered by KB status (e.g. 'critical', 'high')."""
        cache_key = f"db:list_crypto_findings_by_status:{run_id}:{status}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT id, run_id, host_id, ip_address, port_id,
                           service_type, canonical_name,
                           kb_type, kb_status, kb_attack, in_kb
                    FROM crypto_algorithm_finding
                    WHERE run_id = {} AND kb_status = {}
                    """.format(self.placeholder, self.placeholder),
                    (run_id, status),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "id": str(row[0]),
                        "run_id": str(row[1]),
                        "host_id": str(row[2]),
                        "ip_address": row[3],
                        "port_id": str(row[4]) if row[4] else None,
                        "service_type": row[5],
                        "canonical_name": row[6],
                        "kb_type": row[7],
                        "kb_status": row[8],
                        "kb_attack": row[9],
                        "in_kb": row[10],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_crypto_findings_for_report(
        self, run_id: str
    ) -> List[Dict[str, Any]]:
        """List all findings for a run with port number + protocol resolved.

        Performs a LEFT JOIN on ``discovery_port`` so that each finding
        includes the human-readable ``port`` (int) and ``protocol`` (tcp/udp)
        instead of only the opaque ``port_id`` UUID.
        """
        cache_key = f"db:list_crypto_findings_for_report:{run_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT f.id, f.run_id, f.host_id, f.ip_address,
                           f.port_id, f.service_type, f.canonical_name,
                           f.kb_type, f.kb_status, f.kb_attack, f.in_kb,
                           p.port, p.protocol
                    FROM crypto_algorithm_finding f
                    LEFT JOIN discovery_port p ON f.port_id = p.id
                    WHERE f.run_id = {}
                    """.format(self.placeholder),
                    (run_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "id": str(row[0]),
                        "run_id": str(row[1]),
                        "host_id": str(row[2]),
                        "ip_address": row[3],
                        "port_id": str(row[4]) if row[4] else None,
                        "service_type": row[5],
                        "canonical_name": row[6],
                        "kb_type": row[7],
                        "kb_status": row[8],
                        "kb_attack": row[9],
                        "in_kb": row[10],
                        "port": row[11],        # int or None
                        "protocol": row[12],     # tcp/udp or None
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_certificate_details_for_report(
        self, scan_id: str
    ) -> List[Dict[str, Any]]:
        """List certificate details for a scan, resolved to port number.

        Returns one row per unique certificate on each (ip, port) with
        subject, issuer, expiry info, and self-signed status.
        """
        cache_key = f"db:list_certificate_details_for_report:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT c.host_id, h.ip_address,
                           p.port, p.protocol,
                           c.subject, c.issuer,
                           c.not_before, c.not_after,
                           c.days_to_expiry, c.is_expired,
                           c.is_self_signed, c.signature_algorithm,
                           c.public_key_type, c.public_key_bits,
                           c.serial_number
                    FROM certificate_analysis_result c
                    JOIN discovery_host h ON c.host_id = h.id
                    LEFT JOIN discovery_port p ON c.port_id = p.id
                    WHERE c.scan_id = {}
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "host_id": str(row[0]),
                        "ip_address": row[1],
                        "port": row[2],
                        "protocol": row[3],
                        "subject": row[4],
                        "issuer": row[5],
                        "not_before": row[6],
                        "not_after": row[7],
                        "days_to_expiry": row[8],
                        "is_expired": row[9],
                        "is_self_signed": row[10],
                        "signature_algorithm": row[11],
                        "public_key_type": row[12],
                        "public_key_bits": row[13],
                        "serial_number": row[14],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_nmap_services_for_scan(
        self, scan_id: str
    ) -> List[Dict[str, Any]]:
        """List nmap-detected service info for all ports in a scan.

        Returns service_name, service_product, service_tunnel per (ip, port, protocol).
        """
        cache_key = f"db:list_nmap_services_for_scan:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    """
                    SELECT ns.ip_address,
                           np.port, np.protocol,
                           np.service_name, np.service_product,
                           np.service_version, np.service_tunnel
                    FROM nmap_port_result np
                    JOIN nmap_scan_result ns ON np.nmap_scan_id = ns.id
                    WHERE ns.scan_id = {}
                      AND np.state = 'open'
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "ip_address": row[0],
                        "port": row[1],
                        "protocol": row[2],
                        "service_name": row[3],
                        "service_product": row[4],
                        "service_version": row[5],
                        "service_tunnel": row[6],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    def list_os_guesses_for_scan(
        self, scan_id: str
    ) -> List[Dict[str, Any]]:
        """List OS guesses from nmap for each host in a scan.

        Prefers ``scan_comparison.os_guess`` (which comes from nmap), then
        falls back to ``nmap_scan_result.os_guess``.
        """
        cache_key = f"db:list_os_guesses_for_scan:{scan_id}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                # Try scan_comparison first (has os_guess already)
                cursor.execute(
                    """
                    SELECT ip_address, os_guess
                    FROM scan_comparison
                    WHERE scan_id = {}
                      AND os_guess IS NOT NULL
                      AND os_guess != ''
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                if rows:
                    return [
                        {"ip_address": row[0], "os_guess": row[1]}
                        for row in rows
                    ]

                # Fallback to nmap_scan_result
                cursor.execute(
                    """
                    SELECT ip_address, os_guess
                    FROM nmap_scan_result
                    WHERE scan_id = {}
                      AND os_guess IS NOT NULL
                      AND os_guess != ''
                    """.format(self.placeholder),
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {"ip_address": row[0], "os_guess": row[1]}
                    for row in rows
                ]
            finally:
                cursor.close()

        results = self._run_with_retry(action)
        self._cache_set(cache_key, results)
        return results

    # ── Nmap scan results ────────────────────────────────────────────

    def insert_nmap_scan(
        self,
        *,
        scan_id: str,
        host_id: str,
        ip_address: str,
        command_line: Optional[str] = None,
        nmap_version: Optional[str] = None,
        scan_duration_ms: Optional[float] = None,
        os_guess: Optional[str] = None,
        os_matches: Optional[List[Any]] = None,
        error: Optional[str] = None,
    ) -> str:
        nmap_scan_id = self._new_id()
        self._execute(
            """
            INSERT INTO nmap_scan_result (
                id, scan_id, host_id, ip_address,
                command_line, nmap_version, scan_duration_ms,
                os_guess, os_matches, error, captured_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 11)
            ),
            (
                nmap_scan_id,
                scan_id,
                host_id,
                ip_address,
                command_line,
                nmap_version,
                scan_duration_ms,
                os_guess,
                self._json_value(os_matches or []),
                error,
                self._now_value(),
            ),
        )
        return nmap_scan_id

    def insert_nmap_port(
        self,
        *,
        nmap_scan_id: str,
        port: int,
        protocol: str,
        state: str,
        service_name: Optional[str] = None,
        service_product: Optional[str] = None,
        service_version: Optional[str] = None,
        service_extra: Optional[str] = None,
        service_tunnel: Optional[str] = None,
    ) -> str:
        port_id = self._new_id()
        self._execute(
            """
            INSERT INTO nmap_port_result (
                id, nmap_scan_id, port, protocol, state,
                service_name, service_product, service_version,
                service_extra, service_tunnel
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 10)
            ),
            (
                port_id,
                nmap_scan_id,
                port,
                protocol,
                state,
                service_name,
                service_product,
                service_version,
                service_extra,
                service_tunnel,
            ),
        )
        return port_id

    def insert_scan_comparison(
        self,
        *,
        scan_id: str,
        host_id: str,
        ip_address: str,
        tcp_both_open: Optional[List[int]] = None,
        tcp_only_connect: Optional[List[int]] = None,
        tcp_only_nmap: Optional[List[int]] = None,
        tcp_filtered: Optional[List[int]] = None,
        udp_open: Optional[List[int]] = None,
        udp_open_filtered: Optional[List[int]] = None,
        merged_tcp_open: Optional[List[int]] = None,
        concordance_pct: Optional[float] = None,
        connect_duration_ms: Optional[float] = None,
        nmap_duration_ms: Optional[float] = None,
        os_guess: Optional[str] = None,
        connect_phantom: Optional[bool] = None,
    ) -> str:
        comp_id = self._new_id()
        self._execute(
            """
            INSERT INTO scan_comparison (
                id, scan_id, host_id, ip_address,
                tcp_both_open, tcp_only_connect, tcp_only_nmap,
                tcp_filtered, udp_open, udp_open_filtered,
                merged_tcp_open, concordance_pct,
                connect_duration_ms, nmap_duration_ms,
                os_guess, connect_phantom, created_at
            ) VALUES ({})
            """.format(
                ", ".join([self.placeholder] * 17)
            ),
            (
                comp_id,
                scan_id,
                host_id,
                ip_address,
                self._json_value(tcp_both_open or []),
                self._json_value(tcp_only_connect or []),
                self._json_value(tcp_only_nmap or []),
                self._json_value(tcp_filtered or []),
                self._json_value(udp_open or []),
                self._json_value(udp_open_filtered or []),
                self._json_value(merged_tcp_open or []),
                concordance_pct,
                connect_duration_ms,
                nmap_duration_ms,
                os_guess,
                connect_phantom,
                self._now_value(),
            ),
        )
        return comp_id

    def list_nmap_ports(self, nmap_scan_id: str) -> List[Dict[str, Any]]:
        """Return all nmap port results for a given nmap_scan_id."""
        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    f"""
                    SELECT port, protocol, state,
                           service_name, service_product, service_version,
                           service_extra, service_tunnel
                    FROM nmap_port_result
                    WHERE nmap_scan_id = {self.placeholder}
                    ORDER BY protocol, port
                    """,
                    (nmap_scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "port": row[0],
                        "protocol": row[1],
                        "state": row[2],
                        "service_name": row[3],
                        "service_product": row[4],
                        "service_version": row[5],
                        "service_extra": row[6],
                        "service_tunnel": row[7],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        return self._run_with_retry(action)

    def list_scan_comparisons(self, scan_id: str) -> List[Dict[str, Any]]:
        """Return all comparison records for a given scan_id."""
        def action() -> List[Dict[str, Any]]:
            cursor = self.conn.cursor()
            try:
                cursor.execute(
                    f"""
                    SELECT ip_address, concordance_pct, connect_duration_ms,
                           nmap_duration_ms, os_guess, connect_phantom
                    FROM scan_comparison
                    WHERE scan_id = {self.placeholder}
                    ORDER BY ip_address
                    """,
                    (scan_id,),
                )
                rows = cursor.fetchall()
                return [
                    {
                        "ip_address": row[0],
                        "concordance_pct": row[1],
                        "connect_duration_ms": row[2],
                        "nmap_duration_ms": row[3],
                        "os_guess": row[4],
                        "connect_phantom": row[5],
                    }
                    for row in rows
                ]
            finally:
                cursor.close()

        return self._run_with_retry(action)

    def _json_value(self, payload: Any) -> Any:
        if self.backend == "postgres" and Json is not None:
            return Json(payload)
        return json.dumps(payload)

    def _execute(self, statement: str, params: Optional[Iterable[Any]] = None) -> None:
        def action() -> None:
            cursor = self.conn.cursor()
            try:
                cursor.execute(statement, params or [])
                if self.backend == "sqlite":
                    self.conn.commit()
            finally:
                cursor.close()

        self._run_with_retry(action)

    def _fetchone(self, statement: str, params: Iterable[Any]) -> Any:
        def action() -> Any:
            cursor = self.conn.cursor()
            try:
                cursor.execute(statement, params)
                return cursor.fetchone()
            finally:
                cursor.close()

        return self._run_with_retry(action)

    def _cache_get(self, key: str) -> Optional[Any]:
        if not self.cache:
            return None
        try:
            return self.cache.get_json(key)
        except Exception:
            return None

    def _cache_set(self, key: str, payload: Any) -> None:
        if not self.cache:
            return
        try:
            self.cache.set_json(key, payload)
        except Exception:
            return

    def _run_with_retry(self, action: Any) -> Any:
        attempts = max(1, self.retry_attempts)
        for attempt in range(attempts):
            try:
                return action()
            except Exception as exc:
                if not self._should_retry(exc) or attempt >= attempts - 1:
                    raise
                try:
                    if self.backend == "postgres":
                        self.conn.rollback()
                except Exception:
                    pass
                time.sleep(self._retry_delay(attempt))
        return None

    def _should_retry(self, exc: Exception) -> bool:
        if self.backend == "sqlite":
            if isinstance(exc, sqlite3.OperationalError):
                message = str(exc).lower()
                return "locked" in message or "busy" in message
            return False

        if psycopg is None:
            return False

        retryable: tuple = (psycopg.OperationalError,)
        errors = getattr(psycopg, "errors", None)
        if errors is not None:
            retryable = (
                psycopg.OperationalError,
                getattr(errors, "SerializationFailure", Exception),
                getattr(errors, "DeadlockDetected", Exception),
                getattr(errors, "ConnectionException", Exception),
                getattr(errors, "AdminShutdown", Exception),
            )
        return isinstance(exc, retryable)

    def _retry_delay(self, attempt: int) -> float:
        return min(self.retry_backoff * (2**attempt), self.retry_max_backoff)

    @staticmethod
    def _normalize_json_payload(payload: Any) -> Any:
        if payload is None:
            return {}
        if isinstance(payload, str):
            try:
                return json.loads(payload)
            except json.JSONDecodeError:
                return payload
        return payload

    @staticmethod
    def _new_id() -> str:
        return str(uuid.uuid4())

    def _now_value(self) -> Any:
        return self._now_text()

    @staticmethod
    def _now_text() -> str:
        from datetime import datetime

        return datetime.utcnow().isoformat()


def database_from_env() -> Optional[Database]:
    raise RuntimeError("Use database_from_env_configured")


def database_from_env_configured(
    *,
    dsn_override: Optional[str] = None,
    auto_setup: bool = True,
) -> Optional[Database]:
    env_auto_setup = _env_truthy(os.getenv("DISCOVERY_DB_AUTO_SETUP"))
    auto_setup = auto_setup or env_auto_setup

    dsn = dsn_override or os.getenv("DISCOVERY_DB_DSN")
    if not dsn and auto_setup:
        dsn = _build_default_dsn()
    if not dsn:
        return None

    if auto_setup:
        _ensure_postgres_available(dsn)

    cache = cache_from_env()
    db = Database(
        DatabaseConfig(
            dsn=dsn,
            retry_attempts=_env_int("DISCOVERY_DB_RETRY_ATTEMPTS", 3),
            retry_backoff=_env_float("DISCOVERY_DB_RETRY_BACKOFF", 0.5),
            retry_max_backoff=_env_float("DISCOVERY_DB_RETRY_MAX_BACKOFF", 4.0),
        ),
        cache=cache,
    )
    db.ensure_schema()
    return db


def _build_default_dsn() -> str:
    user = os.getenv("DISCOVERY_DB_USER", "quwarian")
    password = os.getenv("DISCOVERY_DB_PASSWORD", "parola123")
    host = os.getenv("DISCOVERY_DB_HOST", "localhost")
    port = os.getenv("DISCOVERY_DB_PORT", "5432")
    database = os.getenv("DISCOVERY_DB_NAME", "quwarian_discovery")
    return f"postgresql://{user}:{password}@{host}:{port}/{database}"


def _ensure_postgres_available(dsn: str) -> None:
    _ensure_psycopg_available()

    try:
        psycopg.connect(dsn).close()
        return
    except Exception:
        pass

    _install_postgres_if_missing()
    _create_role_and_db(dsn)

    psycopg.connect(dsn).close()


def _install_postgres_if_missing() -> None:
    if shutil.which("psql"):
        return
    _run_command(["sudo", "apt-get", "update"])
    _run_command(["sudo", "apt-get", "install", "-y", "postgresql", "postgresql-client"])


def _ensure_psycopg_available() -> None:
    global psycopg, Json
    if psycopg is not None:
        return
    _run_command([sys.executable, "-m", "pip", "install", "psycopg[binary]>=3.1.18"])
    import psycopg as psycopg_module  # type: ignore
    from psycopg.types.json import Json as JsonType  # type: ignore

    psycopg = psycopg_module
    Json = JsonType


def _create_role_and_db(dsn: str) -> None:
    parsed = urlparse(dsn)
    db_user = parsed.username or "quwarian"
    db_pass = parsed.password or "parola123"
    db_name = (parsed.path or "/quwarian_discovery").lstrip("/")

    sql = f"""
    DO $$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{db_user}') THEN
            CREATE ROLE {db_user} LOGIN PASSWORD '{db_pass}';
        END IF;
    END $$;
    """
    _run_command(["sudo", "-u", "postgres", "psql", "-c", sql])
    _run_command(
        [
            "sudo",
            "-u",
            "postgres",
            "psql",
            "-tc",
            f"SELECT 1 FROM pg_database WHERE datname = '{db_name}'",
        ],
        check=False,
    )
    _run_command(["sudo", "-u", "postgres", "createdb", "-O", db_user, db_name], check=False)


def _run_command(command: Sequence[str], *, check: bool = True) -> None:
    result = subprocess.run(command, capture_output=True, text=True)
    if check and result.returncode != 0:
        stderr = result.stderr.strip() or "command failed"
        raise RuntimeError(stderr)


def _env_truthy(value: Optional[str]) -> bool:
    if value is None:
        return False
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError:
        return default
