"""Data models for credentialed host inspection.

These dataclasses describe what the authenticated SSH inspection discovers on a
single host: the listening services, the runtime/library versions behind them,
the configuration files in use, and the network exposure of each service.

They are plain, JSON-serializable structures so they can travel through Celery
and be persisted to the database without special handling.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Exposure classification for a listening socket.
EXPOSURE_NETWORK = "network"      # bound to 0.0.0.0 / :: / a routable address
EXPOSURE_LOCALHOST = "localhost"  # bound to loopback only (127.0.0.0/8, ::1)
EXPOSURE_UNKNOWN = "unknown"


@dataclass(frozen=True)
class ListeningService:
    """One listening socket as reported by ``ss -tlnp`` / ``ss -ulnp``."""

    protocol: str            # "tcp" or "udp"
    local_address: str       # e.g. "0.0.0.0", "127.0.0.1", "[::]"
    port: int
    pid: Optional[int]
    process_name: Optional[str]
    exposure: str            # EXPOSURE_* constant

    def to_dict(self) -> Dict[str, Any]:
        return {
            "protocol": self.protocol,
            "local_address": self.local_address,
            "port": self.port,
            "pid": self.pid,
            "process_name": self.process_name,
            "exposure": self.exposure,
        }


@dataclass(frozen=True)
class RuntimeInfo:
    """A runtime/library detected behind a service and its version."""

    name: str                      # canonical key, e.g. "openssl", "openssh", "jdk"
    version: Optional[str]         # e.g. "1.1.1f"
    raw: Optional[str] = None      # raw command output line
    binary_path: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "raw": self.raw,
            "binary_path": self.binary_path,
        }


@dataclass
class ServiceInspection:
    """Deep-inspection result for a single listening service on the host."""

    port: int
    protocol: str
    process_name: Optional[str]
    binary_path: Optional[str]
    exposure: str
    discovered_by_network_scan: bool         # True if the unauth scan also saw this port
    runtimes: List[RuntimeInfo] = field(default_factory=list)
    config_paths: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "port": self.port,
            "protocol": self.protocol,
            "process_name": self.process_name,
            "binary_path": self.binary_path,
            "exposure": self.exposure,
            "discovered_by_network_scan": self.discovered_by_network_scan,
            "runtimes": [r.to_dict() for r in self.runtimes],
            "config_paths": list(self.config_paths),
            "notes": list(self.notes),
        }


@dataclass
class HostInspectionReport:
    """Top-level result of inspecting one host over an authenticated SSH session."""

    host: str
    reachable: bool
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    error: Optional[str] = None
    services: List[ServiceInspection] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "reachable": self.reachable,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "error": self.error,
            "services": [s.to_dict() for s in self.services],
        }
