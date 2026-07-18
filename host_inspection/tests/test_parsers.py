"""Tests for the pure host-inspection parsers (host_inspection.parsers)."""
from __future__ import annotations

from host_inspection.models import (
    EXPOSURE_LOCALHOST,
    EXPOSURE_NETWORK,
    EXPOSURE_UNKNOWN,
)
from host_inspection.parsers import (
    classify_exposure,
    map_libraries_to_runtime,
    map_process_to_runtime,
    parse_generic_version,
    parse_go_buildinfo_version,
    parse_java_version,
    parse_openssh_version,
    parse_openssl_version,
    parse_os_release,
    parse_readlink,
    parse_ss_output,
)


class TestExpandedRuntimeMapping:
    def test_go_service_maps_to_go(self):
        assert map_process_to_runtime("cockroach", "/usr/local/bin/cockroach") == "go"

    def test_gpg_agent_before_gpg(self):
        # The more specific needle must win.
        assert map_process_to_runtime("gpg-agent", None) == "libgcrypt"

    def test_cups_maps_to_gnutls(self):
        assert map_process_to_runtime("cupsd", None) == "gnutls"

    def test_haproxy_maps_to_openssl(self):
        assert map_process_to_runtime("haproxy", None) == "openssl"


class TestVersionBannerParsers:
    def test_generic_gnutls(self):
        assert parse_generic_version("gnutls-cli 3.7.3") == "3.7.3"

    def test_generic_libgcrypt(self):
        assert parse_generic_version("1.9.4") == "1.9.4"

    def test_generic_none(self):
        assert parse_generic_version("no digits here") is None

    def test_go_buildinfo(self):
        assert parse_go_buildinfo_version("/usr/bin/cockroach: go1.21.3") == "1.21.3"

    def test_go_banner(self):
        assert parse_go_buildinfo_version("go version go1.20 linux/amd64") == "1.20"


SS_TCP_SAMPLE = """\
State    Recv-Q   Send-Q   Local Address:Port   Peer Address:Port   Process
LISTEN   0        128      0.0.0.0:22           0.0.0.0:*           users:(("sshd",pid=890,fd=3))
LISTEN   0        128      127.0.0.1:5432       0.0.0.0:*           users:(("postgres",pid=1234,fd=5))
LISTEN   0        128      [::]:443             [::]:*              users:(("nginx",pid=555,fd=6))
LISTEN   0        128      0.0.0.0:8443         0.0.0.0:*           users:(("java",pid=4242,fd=9))
"""

SS_NOPRIV_SAMPLE = """\
State    Recv-Q   Send-Q   Local Address:Port   Peer Address:Port
LISTEN   0        128      0.0.0.0:22           0.0.0.0:*
"""

SS_UDP_SAMPLE = """\
State    Recv-Q   Send-Q   Local Address:Port   Peer Address:Port   Process
UNCONN   0        0        0.0.0.0:53           0.0.0.0:*           users:(("named",pid=900,fd=20))
UNCONN   0        0        127.0.0.1:323        0.0.0.0:*           users:(("chronyd",pid=700,fd=5))
"""


class TestClassifyExposure:
    def test_wildcard_ipv4(self):
        assert classify_exposure("0.0.0.0") == EXPOSURE_NETWORK

    def test_wildcard_ipv6(self):
        assert classify_exposure("::") == EXPOSURE_NETWORK

    def test_loopback_ipv4(self):
        assert classify_exposure("127.0.0.1") == EXPOSURE_LOCALHOST

    def test_loopback_ipv6(self):
        assert classify_exposure("::1") == EXPOSURE_LOCALHOST

    def test_routable(self):
        assert classify_exposure("10.0.10.5") == EXPOSURE_NETWORK

    def test_empty(self):
        assert classify_exposure("") == EXPOSURE_UNKNOWN


class TestParseSsTcp:
    def test_counts(self):
        svcs = parse_ss_output(SS_TCP_SAMPLE, "tcp")
        assert len(svcs) == 4

    def test_ports(self):
        svcs = parse_ss_output(SS_TCP_SAMPLE, "tcp")
        assert {s.port for s in svcs} == {22, 5432, 443, 8443}

    def test_pid_and_process(self):
        svcs = {s.port: s for s in parse_ss_output(SS_TCP_SAMPLE, "tcp")}
        assert svcs[22].process_name == "sshd"
        assert svcs[22].pid == 890
        assert svcs[8443].process_name == "java"
        assert svcs[8443].pid == 4242

    def test_localhost_postgres(self):
        svcs = {s.port: s for s in parse_ss_output(SS_TCP_SAMPLE, "tcp")}
        assert svcs[5432].exposure == EXPOSURE_LOCALHOST
        assert svcs[443].exposure == EXPOSURE_NETWORK

    def test_ipv6_bracket_parsed(self):
        svcs = {s.port: s for s in parse_ss_output(SS_TCP_SAMPLE, "tcp")}
        assert svcs[443].process_name == "nginx"

    def test_protocol_label(self):
        svcs = parse_ss_output(SS_TCP_SAMPLE, "tcp")
        assert all(s.protocol == "tcp" for s in svcs)


class TestParseSsNoPriv:
    def test_port_without_process(self):
        svcs = parse_ss_output(SS_NOPRIV_SAMPLE, "tcp")
        assert len(svcs) == 1
        assert svcs[0].port == 22
        assert svcs[0].pid is None
        assert svcs[0].process_name is None
        assert svcs[0].exposure == EXPOSURE_NETWORK


class TestParseSsUdp:
    def test_udp(self):
        svcs = {s.port: s for s in parse_ss_output(SS_UDP_SAMPLE, "udp")}
        assert svcs[53].process_name == "named"
        assert svcs[53].protocol == "udp"
        assert svcs[323].exposure == EXPOSURE_LOCALHOST


class TestParseOsRelease:
    def test_ubuntu(self):
        text = 'NAME="Ubuntu"\nVERSION_ID="22.04"\nID=ubuntu\n'
        name, version = parse_os_release(text)
        assert name == "Ubuntu"
        assert version == "22.04"

    def test_missing(self):
        name, version = parse_os_release("ID=something\n")
        assert name is None
        assert version is None


class TestParseVersions:
    def test_openssl(self):
        assert parse_openssl_version("OpenSSL 1.1.1f  31 Mar 2020") == "1.1.1f"

    def test_openssl_3(self):
        assert parse_openssl_version("OpenSSL 3.0.2 15 Mar 2022") == "3.0.2"

    def test_openssh_from_ssh_v(self):
        text = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.4, OpenSSL 3.0.2 15 Mar 2022"
        assert parse_openssh_version(text) == "8.9p1"

    def test_java_legacy(self):
        text = 'openjdk version "1.8.0_292"\nOpenJDK Runtime Environment'
        assert parse_java_version(text) == "1.8.0_292"

    def test_java_modern(self):
        text = 'openjdk version "17.0.1" 2021-10-19'
        assert parse_java_version(text) == "17.0.1"

    def test_readlink(self):
        assert parse_readlink("/usr/bin/java\n") == "/usr/bin/java"

    def test_readlink_empty(self):
        assert parse_readlink("") is None


class TestMapProcessToRuntime:
    def test_sshd(self):
        assert map_process_to_runtime("sshd", None) == "openssh"

    def test_java(self):
        assert map_process_to_runtime("java", "/usr/bin/java") == "jdk"

    def test_nginx_openssl(self):
        assert map_process_to_runtime("nginx", None) == "openssl"

    def test_postgres_openssl(self):
        assert map_process_to_runtime("postgres", None) == "openssl"

    def test_from_binary_path(self):
        assert map_process_to_runtime(None, "/usr/sbin/sshd") == "openssh"

    def test_unknown(self):
        assert map_process_to_runtime("weirdservice", None) is None


class TestMapLibrariesToRuntime:
    SOCAT_MAPS = (
        "7f...  r-xp  /usr/bin/socat\n"
        "7f...  r--p  /usr/lib/x86_64-linux-gnu/libssl.so.3\n"
        "7f...  r--p  /usr/lib/x86_64-linux-gnu/libcrypto.so.3\n"
        "7f...  r--p  /usr/lib/x86_64-linux-gnu/libc.so.6\n"
    )

    def test_socat_links_openssl(self):
        assert map_libraries_to_runtime(self.SOCAT_MAPS) == "openssl"

    def test_gnutls_preferred_over_transitive_libcrypto(self):
        maps = "libcrypto.so.3\nlibgnutls.so.30\n"
        assert map_libraries_to_runtime(maps) == "gnutls"

    def test_none_when_no_crypto_lib(self):
        assert map_libraries_to_runtime("libc.so.6\nlibm.so.6\n") is None

    def test_empty(self):
        assert map_libraries_to_runtime("") is None


class TestFindLibraryPathAndPkgVersion:
    MAPS = (
        "7f.. r-xp /usr/bin/socat\n"
        "7f.. r--p /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.1\n"
        "7f.. r--p /usr/lib/x86_64-linux-gnu/libc.so.6\n"
    )

    def test_find_gnutls_path(self):
        from host_inspection.parsers import find_library_path
        assert find_library_path(self.MAPS, "gnutls") == "/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.1"

    def test_find_returns_none_for_absent(self):
        from host_inspection.parsers import find_library_path
        assert find_library_path(self.MAPS, "wolfssl") is None

    def test_pkg_version_plain(self):
        from host_inspection.parsers import parse_pkg_version
        assert parse_pkg_version("3.7.3-4ubuntu0.2") == "3.7.3"

    def test_pkg_version_with_epoch(self):
        from host_inspection.parsers import parse_pkg_version
        assert parse_pkg_version("1:1.1.1f-1ubuntu2.22") == "1.1.1"
