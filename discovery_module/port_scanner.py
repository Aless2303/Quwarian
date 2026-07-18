from __future__ import annotations

from dataclasses import dataclass, field
import select
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, List, Optional, Sequence, Set, Tuple

from .target_parser import Target


TcpConnector = Callable[[str, int, float], bool]

# UDP prober returns one of: "open", "closed", "open|filtered"
UdpProber = Callable[[str, int, float], str]



@dataclass
class TcpScanConfig:
    timeout_seconds: float = 1.0
    max_workers: int = 200
    phantom_check: bool = True
    phantom_probe_ports: Sequence[int] = tuple(range(65000, 65050))
    phantom_min_open: int = 8
    phantom_open_ratio: float = 0.6


@dataclass
class TcpScanReport:
    target: Target
    scanned_ports: List[int]
    phantom_probe_ports: List[int]
    open_ports: List[int]
    closed_ports: List[int]
    phantom_detected: bool
    phantom_details: Optional[str]


def _default_tcp_connector(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _normalize_ports(ports: Iterable[int]) -> List[int]:
    normalized: List[int] = []
    for port in ports:
        if not isinstance(port, int):
            raise ValueError("Port values must be integers")
        if port < 1 or port > 65535:
            raise ValueError(f"Port out of range: {port}")
        normalized.append(port)
    return sorted(set(normalized))


def scan_tcp_ports(
    target: Target,
    *,
    ports: Optional[Iterable[int]] = None,
    config: Optional[TcpScanConfig] = None,
    connector: Optional[TcpConnector] = None,
) -> TcpScanReport:
    config = config or TcpScanConfig()
    connector = connector or _default_tcp_connector

    if ports is None:
        ports = range(1, 65536)

    scanned_ports = _normalize_ports(ports)

    open_ports: Set[int] = set()
    closed_ports: Set[int] = set()

    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        future_map = {
            executor.submit(connector, str(target.value), port, config.timeout_seconds): port
            for port in scanned_ports
        }
        for future in as_completed(future_map):
            port = future_map[future]
            try:
                alive = future.result()
            except Exception:
                alive = False
            if alive:
                open_ports.add(port)
            else:
                closed_ports.add(port)

    phantom_probe_ports: List[int] = []
    if config.phantom_check:
        phantom_probe_ports = _normalize_ports(config.phantom_probe_ports)
        extra_ports = [p for p in phantom_probe_ports if p not in open_ports and p not in closed_ports]
        if extra_ports:
            with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
                future_map = {
                    executor.submit(connector, str(target.value), port, config.timeout_seconds): port
                    for port in extra_ports
                }
                for future in as_completed(future_map):
                    port = future_map[future]
                    try:
                        alive = future.result()
                    except Exception:
                        alive = False
                    if alive:
                        open_ports.add(port)
                    else:
                        closed_ports.add(port)

    phantom_detected = False
    phantom_details = None
    if config.phantom_check and phantom_probe_ports:
        phantom_open = [p for p in phantom_probe_ports if p in open_ports]
        if phantom_open:
            open_ratio = len(phantom_open) / len(phantom_probe_ports)
            if len(phantom_open) >= config.phantom_min_open and open_ratio >= config.phantom_open_ratio:
                phantom_detected = True
                phantom_details = (
                    f"Phantom port behavior: {len(phantom_open)}/{len(phantom_probe_ports)} "
                    f"ports responded (ratio {open_ratio:.2f})."
                )

    return TcpScanReport(
        target=target,
        scanned_ports=scanned_ports,
        phantom_probe_ports=phantom_probe_ports,
        open_ports=sorted(open_ports),
        closed_ports=sorted(closed_ports),
        phantom_detected=phantom_detected,
        phantom_details=phantom_details,
    )


# ---------------------------------------------------------------------------
# UDP port discovery scanner
# ---------------------------------------------------------------------------

# Well-known UDP ports — used by ``--udp-scan-mode top1000``.
# Sources: IANA Service Name and Transport Protocol Port Number Registry,
# nmap-services top-1000 UDP.
TOP_1000_UDP_PORTS: Tuple[int, ...] = tuple(sorted({
    7, 9, 11, 13, 17, 19, 37, 42, 49, 53, 67, 68, 69, 80, 88, 111,
    120, 123, 135, 136, 137, 138, 139, 158, 161, 162, 177, 192, 194,
    200, 209, 213, 371, 389, 407, 427, 434, 443, 445, 464, 500, 502,
    512, 513, 514, 515, 517, 518, 520, 521, 554, 593, 623, 626, 631,
    636, 655, 657, 694, 749, 750, 765, 783, 800, 853, 873, 993, 995,
    998, 999, 1023, 1024, 1025, 1026, 1027, 1028, 1029, 1030, 1034,
    1035, 1036, 1037, 1038, 1039, 1040, 1041, 1042, 1043, 1044, 1045,
    1046, 1047, 1048, 1049, 1050, 1053, 1060, 1080, 1100, 1194, 1214,
    1241, 1434, 1645, 1646, 1701, 1718, 1719, 1812, 1813, 1900, 1985,
    2000, 2001, 2048, 2049, 2050, 2051, 2148, 2222, 2223, 2967, 3000,
    3052, 3130, 3283, 3389, 3401, 3456, 3478, 3544, 3659, 3702, 3784,
    4000, 4045, 4060, 4070, 4089, 4444, 4500, 4672, 5000, 5001, 5002,
    5060, 5061, 5093, 5351, 5353, 5355, 5432, 5500, 5555, 5632, 5900,
    6000, 6001, 6346, 6481, 6510, 6970, 7000, 7070, 7777, 7778, 8000,
    8080, 8443, 8888, 9000, 9001, 9100, 9200, 9443, 9999, 10000, 10080,
    16384, 16385, 16386, 16387, 16388, 17185, 18233, 20031, 26000, 27015,
    27960, 32768, 32769, 32770, 32771, 32772, 32773, 32774, 32775, 32776,
    32777, 32778, 32779, 32780, 32781, 33281, 34555, 34861, 37444, 44818,
    47808, 49152, 49153, 49154, 49155, 49156, 49157, 49158, 49159, 49160,
    49161, 49162, 49163, 49164, 49165, 49166, 49167, 49168, 49169, 49170,
    49171, 49172, 49173, 49174, 49175, 49176, 49177, 49178, 49179, 49180,
    49181, 49182, 49183, 49184, 49185, 49186, 49187, 49188, 49189, 49190,
    49191, 49192, 49193, 49194, 49195, 49196, 49197, 49198, 49199, 49200,
    51820,
}))


@dataclass
class UdpDiscoveryConfig:
    """Configuration for the UDP port-discovery scanner."""
    timeout_seconds: float = 2.0
    retries: int = 2
    max_workers: int = 300
    # Cap the number of open|filtered ports forwarded to classification.
    # When a host rate-limits ICMP, *every* closed port looks open|filtered;
    # classifying 60k+ ports is pointless and triggers ActivityTimeout.
    max_open_filtered: int = 500
    # Sanity ceiling on flatly-"open" UDP ports. No real host exposes hundreds
    # of open UDP services; a count above this means the "open" verdicts are
    # unreliable (a middlebox/host answering every probe, ICMP mis-attribution,
    # or a scan artifact). Above it, every "open" is demoted to the honest
    # "open|filtered" (still probed in classification) rather than asserted open.
    max_open: int = 50


@dataclass
class UdpDiscoveryReport:
    """Result of UDP port-discovery scan."""
    target: Target
    scanned_ports: List[int]
    open_ports: List[int]
    open_filtered_ports: List[int]
    closed_ports: List[int]
    # True when the open|filtered list was capped at max_open_filtered.
    open_filtered_capped: bool = False
    # True when an implausibly large "open" set was demoted to open|filtered.
    open_demoted: bool = False


def _parse_icmp_port_unreachable(
    packet: bytes, target_ip: str, target_port: int,
) -> bool:
    """Return True if *packet* is an ICMP Destination Unreachable (port)
    message for the given *target_ip* / *target_port* pair.

    Expected packet layout (captured on a raw ICMP socket):
      [IP header (20+ bytes)] [ICMP header (8 bytes)] [Original IP+UDP header]
    """
    if len(packet) < 28:
        return False
    ip_hdr_len = (packet[0] & 0x0F) * 4
    if len(packet) < ip_hdr_len + 8:
        return False
    icmp_type = packet[ip_hdr_len]
    icmp_code = packet[ip_hdr_len + 1]
    # Type 3 = Destination Unreachable, Code 3 = Port Unreachable
    if icmp_type != 3 or icmp_code != 3:
        return False
    inner_offset = ip_hdr_len + 8  # skip ICMP header
    if len(packet) < inner_offset + 20:
        return False
    inner_ip_hdr_len = (packet[inner_offset] & 0x0F) * 4
    if len(packet) < inner_offset + inner_ip_hdr_len + 4:
        return False
    # Protocol must be UDP (17)
    if packet[inner_offset + 9] != 17:
        return False
    inner_dst_ip = socket.inet_ntoa(
        packet[inner_offset + 16 : inner_offset + 20],
    )
    if inner_dst_ip != target_ip:
        return False
    udp_off = inner_offset + inner_ip_hdr_len
    inner_dst_port = struct.unpack(
        "!H", packet[udp_off + 2 : udp_off + 4],
    )[0]
    return inner_dst_port == target_port


# Minimal but service-recognizable payloads for common UDP ports.
# Sending a relevant payload dramatically increases the chance that a service
# sends back a response (→ "open") rather than silently dropping the packet.
_UDP_PORT_PAYLOADS: dict[int, bytes] = {
    53:   (                             # DNS — query for "." NS
        b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x02\x00\x01"
    ),
    69:   (                             # TFTP RRQ for "test" in octet mode
        b"\x00\x01test\x00octet\x00"
    ),
    88:   (                             # Kerberos 5 AS-REQ stub — triggers KRB-ERROR
        b"\x6a\x25\x30\x23"            # APPLICATION [10] (AS-REQ), SEQUENCE
        b"\xa1\x03\x02\x01\x05"        # pvno = 5
        b"\xa2\x03\x02\x01\x0a"        # msg-type = 10 (AS-REQ)
        b"\xa4\x17\x30\x15"            # req-body SEQUENCE
        b"\xa0\x03\x02\x01\x00"        # kdc-options (empty)
        b"\xa1\x03\x02\x01\x00"        # cname stub
        b"\xa2\x09\x1b\x07TESTKRB"    # realm = "TESTKRB"
    ),
    123:  b"\x1b" + b"\x00" * 47,      # NTP client request (mode 3)
    137:  (                             # NetBIOS Name Service — wildcard "*" query
        b"\xab\xcd"                    # Transaction ID
        b"\x01\x10"                    # Flags: query, recursion desired
        b"\x00\x01"                    # Questions: 1
        b"\x00\x00\x00\x00\x00\x00"   # Answers / Auth / Additional: 0
        b"\x20"                        # Name label length = 32
        b"CKCACACACACACACACACACACACACACACA"  # Encoded NetBIOS wildcard "*"
        b"\x00"                        # Root label
        b"\x00\x20"                    # Type: NB
        b"\x00\x01"                    # Class: IN
    ),
    161:  bytes.fromhex(               # SNMP v2c GET public sysDescr
        "302602010104067075626c6963a019020"
        "470bb250902010002010030"
        "0b30090605 2b06010201050000".replace(" ", "")
    ),
    500:  (                             # IKEv2 SA_INIT minimal
        b"\x01\x02\x03\x04\x05\x06\x07\x08\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x21\x20\x22\x08\x00\x00\x00\x00\x00\x00\x00\x1c"
    ),
    514:  (                             # Syslog UDP — RFC 3164 test message
        b"<13>probe: quwarian-test\n"
    ),
    1900: (                             # SSDP M-SEARCH
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"MX: 1\r\n"
        b'ST: ssdp:all\r\n\r\n'
    ),
    5353: (                             # mDNS query for local services
        b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x05_http\x04_tcp\x05local\x00\x00\x0c\x00\x01"
    ),
    47808: (                            # BACnet/IP Who-Is — discover all devices
        b"\x81\x0b\x00\x08"            # BVLC: BACnet/IP, Unicast-NPDU, len=8
        b"\x01\x04"                    # NPDU: version=1, expecting-reply
        b"\x10\x08"                    # APDU: Unconfirmed-REQ, Who-Is
    ),
}


def _udp_probe_payload(port: int) -> bytes:
    return _UDP_PORT_PAYLOADS.get(port, b"\x00")


def _default_udp_prober(host: str, port: int, timeout: float) -> str:
    """Probe a single UDP port and return its status.

    Strategy:
      1. Send a service-relevant UDP payload (zero-byte fallback for unknown ports).
      2. Listen on both the UDP socket and a raw ICMP socket.
      3. If we get a UDP response  →  "open"
      4. If we get ICMP port-unreachable  →  "closed"
      5. Timeout with no reply  →  "open|filtered"
    """
    # Try to create a raw ICMP socket for closed-port detection.
    icmp_sock = None
    try:
        icmp_sock = socket.socket(
            socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP,
        )
        icmp_sock.setblocking(False)
    except (PermissionError, OSError):
        icmp_sock = None

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setblocking(False)
    try:
        # connect() the datagram socket so that an ICMP port-unreachable for a
        # CLOSED port is delivered to userspace as ECONNREFUSED on the next
        # recv() — this enables closed-port detection WITHOUT a raw ICMP socket
        # or root. An UNCONNECTED socket never sees the ICMP error, so every
        # closed port would otherwise look "open|filtered" (the false-positive
        # flood on hosts that rate-limit ICMP).
        udp_sock.connect((host, port))
        udp_sock.send(_udp_probe_payload(port))

        read_list = [udp_sock]
        if icmp_sock is not None:
            read_list.append(icmp_sock)

        ready, _, _ = select.select(read_list, [], [], timeout)
        if not ready:
            return "open|filtered"

        if udp_sock in ready:
            try:
                udp_sock.recv(4096)
                return "open"
            except ConnectionRefusedError:
                return "closed"
            except OSError:
                return "open|filtered"

        if icmp_sock is not None and icmp_sock in ready:
            try:
                pkt = icmp_sock.recv(4096)
                if _parse_icmp_port_unreachable(pkt, host, port):
                    return "closed"
            except OSError:
                pass

        return "open|filtered"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "open|filtered"
    finally:
        udp_sock.close()
        if icmp_sock is not None:
            icmp_sock.close()


def scan_udp_ports(
    target: Target,
    *,
    ports: Optional[Iterable[int]] = None,
    config: Optional[UdpDiscoveryConfig] = None,
    prober: Optional[UdpProber] = None,
    on_progress: Optional[Callable] = None,
) -> UdpDiscoveryReport:
    """Scan UDP ports on *target*, returning open / closed / open|filtered.

    Mirrors :func:`scan_tcp_ports` in design: injectable *prober* for tests,
    ``ThreadPoolExecutor`` for parallelism, and ``_normalize_ports()`` for
    input validation.

    Parameters
    ----------
    target : Target
        The host to scan.
    ports : iterable of int, optional
        Ports to scan.  Defaults to **all** 65 535 ports (1–65 535).
    config : UdpDiscoveryConfig, optional
        Scan tuning (timeout, workers, retries, cap).
    prober : callable, optional
        ``(host, port, timeout) -> str`` returning ``"open"``,
        ``"closed"``, or ``"open|filtered"``.  Injected in tests.
    on_progress : callable, optional
        Heartbeat callback (called every ~1 000 ports) so that
        :class:`ActivityTimeout` does not fire.
    """
    config = config or UdpDiscoveryConfig()
    prober = prober or _default_udp_prober

    if ports is None:
        ports = range(1, 65536)
    scanned_ports = _normalize_ports(ports)

    open_ports: Set[int] = set()
    open_filtered_ports: Set[int] = set()
    closed_ports: Set[int] = set()

    completed = 0
    total = len(scanned_ports)

    def _probe_one(port: int) -> Tuple[int, str]:
        """Probe with retries — first non-ambiguous result wins."""
        best = "open|filtered"
        for attempt in range(max(1, config.retries)):
            status = prober(str(target.value), port, config.timeout_seconds)
            if status == "open":
                return port, "open"
            if status == "closed":
                return port, "closed"
            # still ambiguous — small delay before retry so ICMP rate-limited
            # hosts have time to send the unreachable message
            if attempt < config.retries - 1:
                time.sleep(0.2)
        return port, best

    with ThreadPoolExecutor(max_workers=config.max_workers) as executor:
        future_map = {
            executor.submit(_probe_one, p): p for p in scanned_ports
        }
        for future in as_completed(future_map):
            port, status = future.result()
            if status == "open":
                open_ports.add(port)
            elif status == "closed":
                closed_ports.add(port)
            else:
                open_filtered_ports.add(port)

            completed += 1
            if on_progress and completed % 1000 == 0:
                on_progress(
                    f"udp-discovery {completed}/{total}",
                )

    # Sanity guard: an implausibly large "open" set is untrustworthy (a host or
    # middlebox answering every probe, ICMP rate-limit mis-attribution, or a scan
    # artifact). Demote the whole batch to "open|filtered" — they are still probed
    # during classification, so genuine services are not lost, but they are no
    # longer asserted as confirmed-open. Ports carrying a real service response
    # would already be classified downstream.
    open_demoted = False
    if len(open_ports) > config.max_open:
        open_demoted = True
        open_filtered_ports |= open_ports
        open_ports = set()

    # Cap open|filtered if too many (host drops ICMP → everything looks open)
    capped = False
    if len(open_filtered_ports) > config.max_open_filtered:
        capped = True
        # Keep the most commonly-interesting ports first.
        # Prioritise: ports that appear in TOP_1000_UDP_PORTS, then lowest numbers.
        top_set = set(TOP_1000_UDP_PORTS)
        ranked = sorted(
            open_filtered_ports,
            key=lambda p: (0 if p in top_set else 1, p),
        )
        open_filtered_ports = set(ranked[: config.max_open_filtered])

    return UdpDiscoveryReport(
        target=target,
        scanned_ports=scanned_ports,
        open_ports=sorted(open_ports),
        open_filtered_ports=sorted(open_filtered_ports),
        closed_ports=sorted(closed_ports),
        open_filtered_capped=capped,
        open_demoted=open_demoted,
    )
