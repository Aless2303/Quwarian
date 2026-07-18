# Discovery Module

## Target input parsing

This module currently covers **Step 1: Input Parsing & Target Preparation** from `STEPS.txt`.

It also includes **Step 2: Network Layer Discovery (Layer 2-3)** with ARP, ICMP and TCP ping
fallback logic. Probes are configurable and can be unit-tested via injected runners.

### Accepted input formats

The parser accepts a single string containing one or more target tokens separated by commas or whitespace.

Supported token types:

- **CIDR**: `10.0.10.0/24`
- **IP range**: `10.0.20.0-10.0.30.0` (inclusive, IPv4 only)
- **Single IPv4**: `10.30.0.30`
- **Hostname**: `example.internal` (kept as hostname, DNS resolution happens later)

### Output contract

The parser returns a **deduplicated** list of `Target` objects with:

- `value`: `ipaddress.IPv4Address` for IPs or `str` for hostnames
- `kind`: one of `"ip"`, `"cidr"`, `"range"`, `"hostname"`
- `source`: original input token (for audit/debugging)

### Error handling

- Invalid tokens raise `ValueError` with a list of invalid tokens.
- IPv4 only for now. IPv6 can be added later when required.

### Quick usage

```bash
python -m discovery_module.cli "10.0.10.0/30, 10.0.10.1, example.internal"
```

## Network layer discovery

### Behavior

- **ARP probe** for local/private IPv4 targets (optional).
- **ICMP ping sweep** for all targets (optional).
- **TCP ping** (connect) fallback on configurable ports (optional).

The module returns a `NetworkDiscoveryReport` with per-probe results and a list of
alive/dead targets.

### Quick usage

```python
from discovery_module import NetworkDiscoveryConfig, discover_targets, parse_targets

targets = parse_targets("10.0.10.0/30, buc-router.local")
config = NetworkDiscoveryConfig(tcp_ports=(22, 443), timeout_seconds=1.5)
report = discover_targets(targets, config=config)

print(report.alive_targets)
```

## TCP port scanning (connect scan)

Current implementation supports **TCP connect scanning** with optional full range scanning
and phantom-port detection.

```python
from discovery_module import TcpScanConfig, scan_tcp_ports
from discovery_module.target_parser import Target
import ipaddress

target = Target(value=ipaddress.IPv4Address("10.0.10.156"), kind="ip", source="10.0.10.156")
config = TcpScanConfig(timeout_seconds=1.0, phantom_check=True)

# Scan a subset of ports
report = scan_tcp_ports(target, ports=[22, 80, 443], config=config)
print(report.open_ports, report.phantom_detected)
```

To scan all ports (1-65535), pass no `ports` argument:

```python
report = scan_tcp_ports(target, config=config)
```

## UDP protocol probes (DNS/SNMP/IKE/OpenVPN)

UDP scanning uses **protocol-specific payloads** (multiple variants for some protocols)
and reports `open` only when a response is received. Lack of response is reported as
`open|filtered` by default (you can set `assume_open_on_no_response=False` to keep
`no_response`). If the host returns ICMP "port unreachable", the status is `closed`.

```python
from discovery_module import default_udp_probes, scan_udp_probes
from discovery_module.target_parser import Target
import ipaddress

target = Target(value=ipaddress.IPv4Address("10.2.40.199"), kind="ip", source="10.2.40.199")
report = scan_udp_probes(target, probes=default_udp_probes())

for result in report.results:
	print(result.probe.name, result.probe.port, result.status)
```

Aggressive UDP scan with ICMP detection and adaptive timeouts (requires sudo):

```bash
python3 scripts/run_udp_probes.py 10.0.10.19 --aggressive --timeout 1.0 --retries 3
```

### Hardcore UDP validation (expected services)

This script checks only the UDP services that are expected to exist in the current
infrastructure and fails if they return `no_response`:

```bash
python3 scripts/run_udp_hardcore.py --expected scripts/expected_udp_example.json
```

The expected file is a JSON map of IP → list of UDP ports, for example:

```json
{
	"10.2.40.199": [53, 161],
	"10.0.10.19": [{"port": 1194, "require_response": false}, 51820]
}
```

For UDP services that do not reply to probes (like some OpenVPN/IKE setups),
set `require_response` to `false` so `no_response` is accepted.

## Aggressive service fingerprinting

If the port is `8022`, we attempt an **SSH banner** handshake. If the port is `31337`,
we attempt a **TLS handshake** and store the PEM certificate (banner raw storage).

Fallback probes:
- SSH sends a client banner before reading.
- TLS falls back to a minimal ClientHello probe if the standard handshake fails.

```bash
python3 scripts/run_fingerprint.py 10.0.10.105 --ports 1-65535
```

To execute probes through an SSH hop (run from a single machine):

```bash
python3 scripts/run_fingerprint.py 10.0.10.105 --ports 1-65535 --ssh-hop 10.0.10.178 --ssh-user ubuntu --ssh-key /path/to/key.pem \
	--ssh-option StrictHostKeyChecking=accept-new
```

## SSH service analysis (kex/ciphers/host keys)

This step captures the SSH banner, host key fingerprint, and supported algorithms
using a Paramiko handshake. It does not perform authentication.

Note: scanning should use **local/internal IPs** only. Floating/management IPs
are reserved for administration and are not part of the discovery scan inputs.

By default, the scanner allows legacy `ssh-dss` host keys to cover older servers.
You can disable this by setting `allow_legacy_hostkeys=False` when calling
`analyze_ssh_services`.

```bash
python3 scripts/run_ssh_analysis.py 10.0.10.105 --ports 22,8022
```

To avoid hardcoding SSH ports, you can run a full TCP scan and then analyze
only the detected open ports:

```bash
python3 scripts/run_ssh_analysis_full.py 10.0.10.105 --tcp-timeout 1.0 --ssh-timeout 10
```

The full scan runner includes an SSH prefilter that checks for an SSH banner or
host key before running analysis. Disable it with `--no-ssh-prefilter`.

## TLS/SSL direct analysis

This step performs TLS handshakes on all detected open TCP ports and reports
TLS version, cipher, ALPN, and certificate fingerprint.

```bash
python3 scripts/run_tls_analysis_full.py 10.0.10.156 --tcp-timeout 1.0 --tls-timeout 5
```

By default, certificate validation is disabled to allow self-signed certs.
Enable verification with `--verify-cert`. Use `--no-tls-prefilter` to keep
failed TLS probes in the output.

## STARTTLS service analysis

This step negotiates protocol-specific STARTTLS upgrades (SMTP/IMAP/POP3/FTP/LDAP/XMPP).
It performs the protocol handshake, upgrades to TLS, then reports TLS version,
cipher, ALPN, and certificate fingerprint.

```bash
python3 scripts/run_starttls_analysis_full.py 10.1.30.209 --tcp-timeout 1.0 --starttls-timeout 5
```

Override SMTP EHLO or XMPP domain when needed:

```bash
python3 scripts/run_starttls_analysis_full.py 10.0.10.48 --xmpp-domain example.local
```

## Database crypto analysis

This step probes database services for TLS support and extracts TLS version/cipher/cert details
for PostgreSQL, MySQL/MariaDB, MSSQL, MongoDB, and Redis.

```bash
python3 scripts/run_db_crypto_analysis_full.py 10.1.30.162 --tcp-timeout 1.0 --db-crypto-timeout 5
```

If a database does not support TLS (for example Redis plaintext), the output will report
`no-tls detected` with the banner if available. Use `--no-db-crypto-prefilter` to keep
failed TLS handshakes when the service advertises TLS but the handshake fails.

## VPN protocol analysis

This step probes VPN services (OpenVPN, WireGuard, IPsec/IKE) using protocol-specific
handshakes on standard ports.

```bash
python3 scripts/run_vpn_analysis_full.py 10.0.10.19 --tcp-timeout 1.0 --vpn-timeout 3
```

By default, TCP scan targets port 443 and UDP probes target 500/4500/1194/51820.
Override with `--tcp-ports` or `--udp-ports` as needed.

## QUIC/HTTP3 analysis

This step sends a QUIC version negotiation trigger on UDP ports and reports
supported QUIC versions (used by HTTP/3 deployments).

```bash
python3 scripts/run_quic_analysis_full.py 10.1.30.21 --udp-ports 443,8080 --timeout 2 --retries 2
```

If servers require full-size QUIC Initial packets, increase the minimum datagram size:

```bash
python3 scripts/run_quic_analysis_full.py 10.1.30.21 --udp-ports 443,8080 --min-size 1200
```

## MQTT/MQTTS analysis

This step probes MQTT plaintext (1883) and MQTT over TLS (8883), reporting TLS
version/cipher/cert details for MQTTS and CONNACK codes for plaintext MQTT.

```bash
python3 scripts/run_iot_mqtt_analysis_full.py 10.0.10.19 --tcp-timeout 1.0 --mqtt-timeout 4
```

Use custom ports for non-standard MQTTS deployments:

```bash
python3 scripts/run_iot_mqtt_analysis_full.py 10.3.50.153 --mqtts-ports 8883,18883
```

## Other services analysis (RDP/DNS/DoT/SNMP)

This step probes DNS (UDP 53), SNMP (UDP 161), DNS-over-TLS (TCP 853), and RDP
TLS handshakes (TCP 3389).

```bash
python3 scripts/run_other_services_full.py 10.0.10.19 --tcp-timeout 1.0 --timeout 4
```

## Certificate analysis (all TLS services)

This step runs TLS/STARTTLS/DB-crypto/MQTT/other-services probes and parses
certificate details (issuer, signature algorithm, key type, expiry).

```bash
python3 scripts/run_certificate_analysis_full.py 10.0.10.19 --tcp-timeout 1.0 --tls-timeout 5
```

## Topology mapping (segments + VPN + dependencies)

This step builds a topology graph (segments, nodes, edges) from the latest scan data
stored in PostgreSQL. Provide a VPN peer map JSON to link site-to-site tunnels.

```bash
python3 scripts/run_topology_mapping.py --vpn-peer-map scripts/vpn_peers.json --output topology.json
```

Options:
- `--no-auto-vpn` disables auto VPN edges (edges inferred from VPN service detection).
- `--trace-edges` adds hop-count estimates using `tracepath` if available.
- `--export-format` supports `graph`, `cytoscape`, or `vis` outputs.
- `--summary` prints counts for segments/nodes/edges.

## Combined SSH + TLS analysis (single TCP scan)

To avoid scanning TCP ports twice, use the combined runner. It performs a
single TCP scan and then runs SSH + TLS analysis on the same port list:

```bash
python3 scripts/run_ssh_tls_analysis_full.py 10.0.10.156 --tcp-timeout 1.0 --ssh-timeout 10 --tls-timeout 5
```

## PostgreSQL persistence

All scan runners can write to PostgreSQL. Provide a DSN or let the tool build a
default local DSN and auto-install PostgreSQL if missing (uses `sudo`).

Environment variables:
- `DISCOVERY_DB_DSN`: full PostgreSQL DSN
- `DISCOVERY_DB_AUTO_SETUP`: `true` to auto-install/create DB
- `DISCOVERY_DB_USER`, `DISCOVERY_DB_PASSWORD`, `DISCOVERY_DB_HOST`, `DISCOVERY_DB_PORT`, `DISCOVERY_DB_NAME`
- `DISCOVERY_DB_RETRY_ATTEMPTS`, `DISCOVERY_DB_RETRY_BACKOFF`, `DISCOVERY_DB_RETRY_MAX_BACKOFF`

Defaults when auto-setup is enabled:
- user: `quwarian`
- password: `parola123`
- db: `quwarian_discovery`

### Redis caching (optional)

List queries used by topology mapping can be cached in Redis to avoid repeated reads
when iterating on reports. Enable caching via environment variables:

- `DISCOVERY_CACHE_ENABLED=true`
- `DISCOVERY_CACHE_REDIS_URL=redis://localhost:6379/0`
- `DISCOVERY_CACHE_TTL=300` (seconds)
- `DISCOVERY_CACHE_RETRY_ATTEMPTS`, `DISCOVERY_CACHE_RETRY_BACKOFF`, `DISCOVERY_CACHE_RETRY_MAX_BACKOFF`

Example (local-only IPs):

```bash
export DISCOVERY_DB_AUTO_SETUP=true
export DISCOVERY_DB_DSN="postgresql://quwarian:quwarian@localhost:5432/quwarian_discovery"
python3 scripts/run_ssh_analysis_full.py 10.0.10.156 --tcp-timeout 1.0 --ssh-timeout 10
```

If a server is slow to send its SSH banner, increase the banner timeout and retries:

```bash
python3 scripts/run_ssh_analysis.py 10.0.10.105 --ports 22 --timeout 10 --banner-timeout 15 --retries 2
```

For legacy servers that only expose `ssh-dss` (DSA) host keys, the analyzer
automatically falls back to `ssh-keyscan` to capture the host key fingerprint.

If Paramiko cannot complete a handshake (banner/session errors), the scanner
uses `ssh-keyscan` as a fallback. Disable it with `--no-keyscan-fallback`.

The output includes banner + algorithm lists per port:

```
10.0.10.105 22/ssh -> ok banner=SSH-2.0-OpenSSH_9.0 host_key=ssh-ed25519 fingerprint=SHA256:...
	kex: curve25519-sha256, diffie-hellman-group14-sha1
	host_key_algs: ssh-ed25519, ssh-rsa
	ciphers_c2s: aes128-ctr, aes256-ctr
	ciphers_s2c: aes128-ctr, aes256-ctr
```

### Full-range stress test (VM)

For a heavier real scan on a VM:

```bash
python3 scripts/run_tcp_scan_full.py 10.0.10.156
```

### Hardcore validation against current infrastructure

The script below checks the known TCP ports for each VM and reports any missing/unexpected
ports or phantom behavior:

```bash
python3 scripts/run_tcp_hardcore.py
```

## VM bootstrap (auto-install deps)

To avoid manual package installs on each VM, run:

```bash
./scripts/bootstrap_vm.sh
```

This installs `python3`, `python3-venv`, `python3-pip` and `arping`, then creates a
virtual environment and installs any Python requirements.

Run tests after bootstrap:

```bash
./scripts/run_tests.sh
```
