"""Pure parsing functions for credentialed host-inspection command output.

Everything here is a pure function: it takes the raw text output of a remote
command (``ss``, ``cat /etc/os-release``, ``openssl version``, ``java -version``,
``sshd -V`` …) and returns structured data. No SSH, no I/O, no global state —
which makes the whole detection logic fully unit-testable without a real host.

The SSH transport (``ssh_client.py``) and the orchestration (``inspector.py``)
stay deliberately thin and delegate all interpretation here.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .models import (
    EXPOSURE_LOCALHOST,
    EXPOSURE_NETWORK,
    EXPOSURE_UNKNOWN,
    ListeningService,
)


def classify_exposure(local_address: str) -> str:
    """Classify a listening socket's local address as network/localhost/unknown.

    Loopback (``127.0.0.0/8``, ``::1``) is localhost-only; wildcard
    (``0.0.0.0``, ``::``, ``*``) and routable addresses are network-exposed.
    """
    addr = (local_address or "").strip().strip("[]").lower()
    if not addr:
        return EXPOSURE_UNKNOWN
    if addr in ("0.0.0.0", "::", "*"):
        return EXPOSURE_NETWORK
    if addr == "::1" or addr.startswith("127."):
        return EXPOSURE_LOCALHOST
    # ::ffff:127.0.0.1 style mapped loopback
    if addr.startswith("::ffff:127."):
        return EXPOSURE_LOCALHOST
    return EXPOSURE_NETWORK


def _split_address_port(endpoint: str) -> Tuple[Optional[str], Optional[int]]:
    """Split an ``ss`` local endpoint like ``0.0.0.0:22`` or ``[::]:443``."""
    endpoint = endpoint.strip()
    if not endpoint:
        return None, None
    # IPv6 form: [::]:443  or  [::1]:5432
    m = re.match(r"^\[(?P<addr>[^\]]+)\]:(?P<port>\d+|\*)$", endpoint)
    if not m:
        # IPv4 / star form: 0.0.0.0:22  or  *:111
        m = re.match(r"^(?P<addr>[^:]+):(?P<port>\d+|\*)$", endpoint)
    if not m:
        return None, None
    addr = m.group("addr")
    port_raw = m.group("port")
    if port_raw == "*":
        return addr, None
    return addr, int(port_raw)


def _parse_ss_process(field_text: str) -> Tuple[Optional[int], Optional[str]]:
    """Extract (pid, process_name) from an ``ss`` users field.

    Example field: ``users:(("sshd",pid=890,fd=3))``. When ss is run without
    sufficient privileges the field may be absent, yielding ``(None, None)``.
    """
    m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', field_text)
    if not m:
        return None, None
    return int(m.group(2)), m.group(1)


def parse_ss_output(text: str, protocol: str) -> List[ListeningService]:
    """Parse ``ss -tlnp`` (tcp) or ``ss -ulnp`` (udp) output.

    Only ``LISTEN`` rows (TCP) or ``UNCONN`` rows (UDP) are considered. Header
    lines and malformed rows are skipped.
    """
    services: List[ListeningService] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        upper = line.upper()
        if upper.startswith("STATE") or upper.startswith("NETID"):
            continue  # header
        parts = line.split()
        # Find the local endpoint: ss columns are
        # [Netid] State Recv-Q Send-Q Local:Port Peer:Port [Process...]
        # We locate the first token that looks like address:port.
        endpoint_idx = None
        for idx, token in enumerate(parts):
            addr, port = _split_address_port(token)
            if addr is not None and port is not None:
                endpoint_idx = idx
                break
        if endpoint_idx is None:
            continue
        addr, port = _split_address_port(parts[endpoint_idx])
        if port is None:
            continue
        process_field = " ".join(parts[endpoint_idx + 1:])
        pid, pname = _parse_ss_process(process_field)
        services.append(
            ListeningService(
                protocol=protocol,
                local_address=addr or "",
                port=port,
                pid=pid,
                process_name=pname,
                exposure=classify_exposure(addr or ""),
            )
        )
    return services


def parse_os_release(text: str) -> Tuple[Optional[str], Optional[str]]:
    """Parse ``/etc/os-release`` into (NAME, VERSION_ID)."""
    name: Optional[str] = None
    version: Optional[str] = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("NAME="):
            name = line[len("NAME="):].strip().strip('"')
        elif line.startswith("VERSION_ID="):
            version = line[len("VERSION_ID="):].strip().strip('"')
    return name, version


def parse_openssl_version(text: str) -> Optional[str]:
    """Extract the version from ``openssl version`` output.

    Example: ``OpenSSL 1.1.1f  31 Mar 2020`` -> ``1.1.1f``.
    """
    m = re.search(r"OpenSSL\s+([0-9][0-9a-z.\-]*)", text)
    return m.group(1) if m else None


def parse_openssh_version(text: str) -> Optional[str]:
    """Extract the OpenSSH version from ``ssh -V`` / ``sshd -V`` output.

    Example: ``OpenSSH_8.9p1 Ubuntu-3ubuntu0.4, OpenSSL 3.0.2`` -> ``8.9p1``.
    """
    m = re.search(r"OpenSSH_([0-9]+\.[0-9]+(?:p[0-9]+)?)", text)
    return m.group(1) if m else None


def parse_java_version(text: str) -> Optional[str]:
    """Extract the Java version from ``java -version`` output (printed to stderr).

    Handles ``openjdk version "1.8.0_292"`` and ``openjdk version "17.0.1"``.
    """
    m = re.search(r'version\s+"([^"]+)"', text)
    return m.group(1) if m else None


def parse_generic_version(text: str) -> Optional[str]:
    """Extract the first dotted version token from a tool's version banner.

    Works for libraries whose ``--version`` output embeds a plain ``X.Y[.Z]``
    string, e.g. ``gnutls-cli 3.7.3``, ``libgcrypt 1.9.4``, ``Botan 2.19.3``.
    """
    if not text:
        return None
    m = re.search(r"([0-9]+\.[0-9]+(?:\.[0-9]+)?)", text)
    return m.group(1) if m else None


def parse_go_buildinfo_version(text: str) -> Optional[str]:
    """Extract the Go toolchain version from a binary's build info.

    Parses the output of ``go version <binary>`` /
    ``go version -m <binary>`` (e.g. ``mybin: go1.21.3``) or a bare
    ``go version`` banner (``go version go1.21.3 linux/amd64``) into the numeric
    part ``1.21.3`` so it compares under the generic scheme.
    """
    if not text:
        return None
    m = re.search(r"go([0-9]+\.[0-9]+(?:\.[0-9]+)?)", text)
    return m.group(1) if m else None


def parse_readlink(text: str) -> Optional[str]:
    """Intoarce path-ul real al executabilului din output-ul `readlink`.

    In inspectia gazdei se ruleaza:
        readlink -f /proc/<pid>/exe

    `/proc/<pid>/exe` este un symlink catre executabilul procesului. `readlink`
    rezolva symlink-ul, iar functia aceasta ia prima linie utila, elimina
    spatiile/newline-urile si intoarce path-ul final. Daca output-ul este gol,
    intoarce None.
    """
    path = text.strip().splitlines()[0].strip() if text.strip() else ""
    return path or None


# Mapping of process / binary basename to the canonical runtime key used by the
# capability matrix. Order matters: more specific names first.
# Order matters: the FIRST substring match wins, so more specific needles must
# precede generic ones (e.g. "gpg-agent" before "gpg"). Each entry maps a
# listening process / binary name to the crypto library it links against.
_PROCESS_RUNTIME_HINTS = (
    ("sshd", "openssh"),
    ("ssh", "openssh"),
    ("java", "jdk"),
    # Go-based services link the Go crypto stdlib, not OpenSSL.
    ("cockroach", "go"),
    ("etcd", "go"),
    ("vault", "go"),
    ("consul", "go"),
    ("traefik", "go"),
    ("caddy", "go"),
    ("prometheus", "go"),
    ("grafana", "go"),
    ("dockerd", "go"),
    ("containerd", "go"),
    # GnuPG primitives come from Libgcrypt.
    ("gpg-agent", "libgcrypt"),
    ("gpgsm", "libgcrypt"),
    ("gpg", "libgcrypt"),
    ("dirmngr", "libgcrypt"),
    # CUPS links GnuTLS on Linux.
    ("cupsd", "gnutls"),
    ("cups", "gnutls"),
    # OpenSSL-linked daemons (the common majority).
    ("nginx", "openssl"),
    ("httpd", "openssl"),
    ("apache2", "openssl"),
    ("haproxy", "openssl"),
    ("lighttpd", "openssl"),
    ("postgres", "openssl"),
    ("mysqld", "openssl"),
    ("mariadbd", "openssl"),
    ("mongod", "openssl"),
    ("redis-server", "openssl"),
    ("redis", "openssl"),
    ("mosquitto", "openssl"),
    ("named", "openssl"),
    ("unbound", "openssl"),
    ("dovecot", "openssl"),
    ("postfix", "openssl"),
    ("master", "openssl"),
    ("exim", "openssl"),
    ("vsftpd", "openssl"),
    ("proftpd", "openssl"),
    ("pure-ftpd", "openssl"),
    ("slapd", "openssl"),
    ("coturn", "openssl"),
    ("smbd", "openssl"),
    ("openvpn", "openssl"),
    ("strongswan", "openssl"),
    ("charon", "openssl"),
    ("stunnel", "openssl"),
)


_CONFIG_SUFFIXES = (".conf", ".cnf", ".cfg", ".ini")
_CONFIG_FLAGS = ("-c", "-f", "--config", "--config-file", "--conf")


def extract_config_paths_from_cmdline(cmdline_text: str) -> List[str]:
    """Extrage best-effort fisiere de configurare din linia de comanda.

    `/proc/<pid>/cmdline` nu este text normal separat prin spatii. Argumentele
    sunt separate prin caracterul NUL (`\x00`). De aceea primul pas este sa
    inlocuim NUL cu spatiu si sa obtinem lista de argumente.

    Functia cauta doua tipuri de indicii:
      1. un flag de configurare urmat de un path absolut:
         -c /etc/ssh/sshd_config, --config /etc/app/config.yaml etc.;
      2. un argument care este deja path absolut si se termina in .conf, .cnf,
         .cfg sau .ini.

    Rezultatul este folosit in raport pentru recomandari mai concrete: daca stim
    fisierul de configurare probabil, putem spune unde se aplica remedierea.
    """
    raw = cmdline_text.replace("\x00", " ")
    tokens = [t for t in raw.split() if t]
    found: List[str] = []
    for idx, token in enumerate(tokens):
        lower = token.lower()
        if token in _CONFIG_FLAGS and idx + 1 < len(tokens):
            candidate = tokens[idx + 1]
            if candidate.startswith("/"):
                found.append(candidate)
        elif token.startswith("/") and lower.endswith(_CONFIG_SUFFIXES):
            found.append(token)
    # De-duplicate, preserve order.
    seen = set()
    unique: List[str] = []
    for path in found:
        if path not in seen:
            seen.add(path)
            unique.append(path)
    return unique


# Loaded shared object (.so) → crypto runtime. Read from /proc/<pid>/maps (the
# libraries the process ACTUALLY linked). Ordering encodes "which library is the
# primary TLS/crypto provider when several are loaded": the active TLS layer
# (libssl.so, libgnutls, NSS, mbedTLS, wolfSSL, Botan) wins over libraries that
# are commonly pulled in only transitively (libgcrypt, bare libcrypto). Needles
# are precise (``libssl.so`` not ``libssl``) so NSS's ``libssl3.so`` is not
# mistaken for OpenSSL.
_LIBRARY_RUNTIME_HINTS = (
    ("libssl.so", "openssl"),       # OpenSSL TLS — strongest, most common signal
    ("libgnutls", "gnutls"),        # GnuTLS TLS (e.g. OpenLDAP, CUPS)
    ("libssl3.so", "nss"),          # NSS TLS layer
    ("libnss3", "nss"),
    ("libmbedtls", "mbedtls"),
    ("libmbedcrypto", "mbedtls"),
    ("libwolfssl", "wolfssl"),
    ("libbotan", "botan"),
    ("libssh.so", "libssh"),
    ("libgcrypt", "libgcrypt"),     # direct libgcrypt user (below the TLS libs)
    ("libcrypto.so", "openssl"),    # OpenSSL crypto primitives only — catch-all
)


def map_libraries_to_runtime(text: Optional[str]) -> Optional[str]:
    """Infer a process's crypto runtime from its loaded shared objects.

    ``text`` is the content of ``/proc/<pid>/maps`` (or ``ldd`` output). Returns
    a canonical runtime key (``"openssl"``, ``"gnutls"`` …) or ``None``. By
    reading what the running process ACTUALLY links, any service — a known
    daemon, a generic relay (socat), or a bespoke binary — resolves to the real
    cryptographic library it uses, with no per-service hardcoding.
    """
    if not text:
        return None
    low = text.lower()
    for needle, runtime in _LIBRARY_RUNTIME_HINTS:
        if needle in low:
            return runtime
    return None


# Reverse view: which .so name fragments belong to each runtime (for locating
# the exact library file a process loaded, so its version can be read).
_RUNTIME_LIB_NEEDLES = {
    "openssl": ("libssl.so", "libcrypto.so"),
    "gnutls": ("libgnutls",),
    "libgcrypt": ("libgcrypt",),
    "mbedtls": ("libmbedtls", "libmbedcrypto"),
    "wolfssl": ("libwolfssl",),
    "botan": ("libbotan",),
    "nss": ("libssl3.so", "libnss3"),
    "libssh": ("libssh.so",),
}


def find_library_path(text: Optional[str], runtime: str) -> Optional[str]:
    """Return the on-disk path of the loaded ``runtime`` library from maps text.

    Scans ``/proc/<pid>/maps`` (or ``ldd``) output for the shared object that
    belongs to ``runtime`` and returns its absolute path (e.g.
    ``/usr/lib/x86_64-linux-gnu/libgnutls.so.30``) so the OS package manager can
    report its exact version.
    """
    needles = _RUNTIME_LIB_NEEDLES.get(runtime, ())
    if not text or not needles:
        return None
    for line in text.splitlines():
        low = line.lower()
        if any(n in low for n in needles):
            m = re.search(r"(/\S+\.so[\w.]*)", line)
            if m:
                return m.group(1)
    return None


def parse_pkg_version(text: Optional[str]) -> Optional[str]:
    """Extract a dotted version from ``dpkg-query``/``rpm`` output.

    e.g. ``3.7.3-4ubuntu0.2`` -> ``3.7.3``; ``1:1.1.1f-1ubuntu2`` -> ``1.1.1``.
    """
    if not text:
        return None
    # Drop a leading epoch ("1:") if present, then take the first dotted token.
    cleaned = re.sub(r"^\s*\d+:", "", text.strip())
    return parse_generic_version(cleaned)


def map_process_to_runtime(process_name: Optional[str], binary_path: Optional[str]) -> Optional[str]:
    """Map a listening process to its primary crypto runtime key.

    Returns a canonical runtime key (``"openssh"``, ``"jdk"``, ``"openssl"``)
    or ``None`` when the process is not recognised. ``sshd`` maps to OpenSSH and
    ``java`` to the JDK; most TLS-terminating daemons map to OpenSSL.
    """
    candidates = []
    if process_name:
        candidates.append(process_name.strip().lower())
    if binary_path:
        candidates.append(binary_path.strip().lower().rsplit("/", 1)[-1])
    for cand in candidates:
        for needle, runtime in _PROCESS_RUNTIME_HINTS:
            if needle in cand:
                return runtime
    return None
