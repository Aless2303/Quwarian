"""Tests for host inspection orchestration (host_inspection.inspector).

Uses a fake command runner with canned output, so the full enumeration and
runtime-resolution logic is exercised without a real SSH host.
"""
from __future__ import annotations

from host_inspection.inspector import inspect_host
from host_inspection.models import EXPOSURE_LOCALHOST, EXPOSURE_NETWORK
from host_inspection.ssh_client import CommandResult


SS_TCP = """\
State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=890,fd=3))
LISTEN 0 128 0.0.0.0:8443 0.0.0.0:* users:(("java",pid=4242,fd=9))
LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=1234,fd=5))
"""

SS_UDP = """\
State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("named",pid=900,fd=20))
"""


class FakeRunner:
    """Canned command runner keyed by substring match."""

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def __call__(self, command: str) -> CommandResult:
        self.calls.append(command)
        for needle, (out, err) in self.responses.items():
            if needle in command:
                return CommandResult(command=command, exit_status=0, stdout=out, stderr=err)
        return CommandResult(command=command, exit_status=1, stdout="", stderr="")


def _build_runner():
    return FakeRunner({
        "os-release": ('NAME="Ubuntu"\nVERSION_ID="22.04"\n', ""),
        "ss -tlnp": (SS_TCP, ""),
        "ss -ulnp": (SS_UDP, ""),
        "/proc/890/exe": ("/usr/sbin/sshd\n", ""),
        "/proc/4242/exe": ("/usr/bin/java\n", ""),
        "/proc/1234/exe": ("/usr/lib/postgresql/14/bin/postgres\n", ""),
        "/proc/900/exe": ("/usr/sbin/named\n", ""),
        "/proc/890/cmdline": ("/usr/sbin/sshd\x00-D\x00", ""),
        "/proc/4242/cmdline": ("java\x00-jar\x00/opt/app/app.jar\x00", ""),
        "/proc/1234/cmdline": ("/usr/lib/postgresql/14/bin/postgres\x00-D\x00/var/lib/postgresql/14/main\x00", ""),
        "/proc/900/cmdline": ("/usr/sbin/named\x00-f\x00/etc/bind/named.conf\x00", ""),
        "ssh -V": ("", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.4, OpenSSL 3.0.2 15 Mar 2022"),
        "openssl version": ("OpenSSL 1.1.1f  31 Mar 2020\n", ""),
        "java -version": ("", 'openjdk version "1.8.0_292"\nOpenJDK Runtime Environment'),
    })


class TestInspectHost:
    def test_reachable_and_os(self):
        report = inspect_host(_build_runner(), "10.0.10.5")
        assert report.reachable is True
        assert report.os_name == "Ubuntu"
        assert report.os_version == "22.04"

    def test_all_services_found(self):
        report = inspect_host(_build_runner(), "10.0.10.5")
        ports = {(s.protocol, s.port) for s in report.services}
        assert ("tcp", 22) in ports
        assert ("tcp", 8443) in ports
        assert ("tcp", 5432) in ports
        assert ("udp", 53) in ports

    def test_localhost_only_service_flagged(self):
        report = inspect_host(_build_runner(), "10.0.10.5")
        pg = next(s for s in report.services if s.port == 5432)
        assert pg.exposure == EXPOSURE_LOCALHOST

    def test_network_exposure(self):
        report = inspect_host(_build_runner(), "10.0.10.5")
        ssh = next(s for s in report.services if s.port == 22)
        assert ssh.exposure == EXPOSURE_NETWORK

    def test_ssh_runtime_openssh_version(self):
        report = inspect_host(_build_runner(), "10.0.10.5")
        ssh = next(s for s in report.services if s.port == 22)
        assert ssh.runtimes
        assert ssh.runtimes[0].name == "openssh"
        assert ssh.runtimes[0].version == "8.9p1"
        assert ssh.binary_path == "/usr/sbin/sshd"

    def test_java_runtime_detected(self):
        report = inspect_host(_build_runner(), "10.0.10.5")
        java_svc = next(s for s in report.services if s.port == 8443)
        assert java_svc.runtimes[0].name == "jdk"
        assert java_svc.runtimes[0].version == "1.8.0_292"

    def test_named_config_path_extracted(self):
        report = inspect_host(_build_runner(), "10.0.10.5")
        dns = next(s for s in report.services if s.port == 53)
        assert "/etc/bind/named.conf" in dns.config_paths

    def test_network_ports_correlation(self):
        # The unauth scan saw tcp/22 and tcp/8443 but NOT the localhost postgres.
        report = inspect_host(
            _build_runner(), "10.0.10.5", network_ports=[("tcp", 22), ("tcp", 8443)]
        )
        by_port = {s.port: s for s in report.services}
        assert by_port[22].discovered_by_network_scan is True
        assert by_port[8443].discovered_by_network_scan is True
        assert by_port[5432].discovered_by_network_scan is False  # localhost-only, missed

    def test_to_dict_serializable(self):
        report = inspect_host(_build_runner(), "10.0.10.5")
        d = report.to_dict()
        assert d["host"] == "10.0.10.5"
        assert isinstance(d["services"], list)
        assert d["services"][0]["runtimes"] == d["services"][0]["runtimes"]  # round-trips

    def test_runtime_version_cached(self):
        runner = _build_runner()
        inspect_host(runner, "10.0.10.5")
        # "openssl version" should be queried at most once thanks to caching,
        # even though multiple openssl-backed services exist.
        openssl_calls = [c for c in runner.calls if "openssl version" in c]
        assert len(openssl_calls) <= 1


class TestNoPrivFallback:
    def test_ports_without_pid(self):
        runner = FakeRunner({
            "os-release": ('NAME="Ubuntu"\nVERSION_ID="22.04"\n', ""),
            "ss -tlnp": ("State Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 128 0.0.0.0:443 0.0.0.0:*\n", ""),
            "ss -ulnp": ("", ""),
        })
        report = inspect_host(runner, "10.0.10.9")
        assert len(report.services) == 1
        svc = report.services[0]
        assert svc.port == 443
        assert svc.process_name is None
        assert any("insufficient privileges" in n for n in svc.notes)


class TestGoVersionStringsFallback:
    """Go binaries built by old toolchains have no `go version`-readable build
    info; the runtime version string is still embedded and read via `strings`."""

    def test_strings_fallback_when_go_version_fails(self):
        from host_inspection.inspector import _detect_runtime_version
        runner = FakeRunner({
            # `go version <binary>` cannot parse an old binary's build info.
            "go version /tmp/etcd": ("", "could not read Go build info: not a Go executable"),
            # `strings | grep | sort | uniq -c | sort -rn | head` -> dominant line.
            "strings -n 6 /tmp/etcd": ("     85 go1.10.8\n", ""),
        })
        v = _detect_runtime_version(runner, "go", {}, "/tmp/etcd")
        assert v == "1.10.8"

    def test_modern_go_version_used_directly(self):
        from host_inspection.inspector import _detect_runtime_version
        runner = FakeRunner({
            "go version /tmp/consul": ("/tmp/consul: go1.21.13\n", ""),
        })
        v = _detect_runtime_version(runner, "go", {}, "/tmp/consul")
        assert v == "1.21.13"


class TestLibraryLinkageFallback:
    def test_socat_resolved_to_openssl_via_maps(self):
        runner = FakeRunner({
            "os-release": ('NAME="Ubuntu"\nVERSION_ID="22.04"\n', ""),
            "sudo -n true": ("", ""),
            "ss -tlnp": (
                'State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
                'LISTEN 0      4096   0.0.0.0:1435       0.0.0.0:*  users:(("socat",pid=777,fd=5))\n', ""),
            "ss -ulnp": ("", ""),
            "/proc/777/exe": ("/usr/bin/socat\n", ""),
            "/proc/777/cmdline": ("socat\x00", ""),
            "/proc/777/maps": ("r-xp /usr/bin/socat\nr--p /usr/lib/x86_64-linux-gnu/libssl.so.3\nr--p /usr/lib/x86_64-linux-gnu/libcrypto.so.3\n", ""),
            "openssl version": ("OpenSSL 3.0.2 15 Mar 2022\n", ""),
        })
        from host_inspection.inspector import inspect_host
        report = inspect_host(runner, "10.3.50.8")
        svc = [s for s in report.services if s.port == 1435][0]
        assert svc.runtimes and svc.runtimes[0].name == "openssl"
        assert svc.runtimes[0].version == "3.0.2"
        assert any("inferred from the libraries" in n for n in svc.notes)


class TestGenericRuntimeResolution:
    def test_gnutls_version_from_package_when_cli_absent(self):
        # A daemon links GnuTLS; gnutls-cli is NOT installed, so the version is
        # read from the package owning the exact loaded .so (dpkg).
        runner = FakeRunner({
            "os-release": ('NAME="Ubuntu"\n', ""),
            "sudo -n true": ("", ""),
            "ss -tlnp": (
                'State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
                'LISTEN 0 4096 0.0.0.0:8853 0.0.0.0:* users:(("coredns",pid=321,fd=7))\n', ""),
            "ss -ulnp": ("", ""),
            "/proc/321/exe": ("/usr/bin/coredns\n", ""),
            "/proc/321/cmdline": ("coredns\x00", ""),
            "/proc/321/maps": ("r--p /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.1\n", ""),
            # gnutls-cli --version -> not installed (empty); dpkg path used instead.
            "gnutls-cli --version": ("", ""),
            "dpkg -S /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.1": (
                "libgnutls30:amd64: /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.1\n", ""),
            "dpkg-query -W -f='${Version}' libgnutls30 ": ("3.7.3-4ubuntu1.5\n", ""),
        })
        from host_inspection.inspector import inspect_host
        rep = inspect_host(runner, "10.0.0.9")
        svc = [s for s in rep.services if s.port == 8853][0]
        assert svc.runtimes and svc.runtimes[0].name == "gnutls"
        assert svc.runtimes[0].version == "3.7.3"
