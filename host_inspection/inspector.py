"""Orchestration for credentialed host inspection.

``inspect_host`` is written against an injectable *command runner*
(``Callable[[str], CommandResult]``) rather than a live SSH session, so the full
enumeration/resolution logic can be unit-tested with canned command output. The
thin ``inspect_host_with_credentials`` wrapper wires a real
:class:`HostSshClient` into the same logic.

The inspection is strictly read-only: it lists listening sockets, resolves each
process to its binary and crypto runtime, reads the runtime version, and notes
config-file hints from the process command line. It never modifies the host.
"""
from __future__ import annotations

import logging
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from .models import (
    HostInspectionReport,
    RuntimeInfo,
    ServiceInspection,
)
from .parsers import (
    extract_config_paths_from_cmdline,
    find_library_path,
    map_libraries_to_runtime,
    map_process_to_runtime,
    parse_generic_version,
    parse_go_buildinfo_version,
    parse_java_version,
    parse_openssh_version,
    parse_openssl_version,
    parse_os_release,
    parse_pkg_version,
    parse_readlink,
    parse_ss_output,
)
from .ssh_client import CommandResult, HostSshClient, SshCredentials

logger = logging.getLogger(__name__)

CommandRunner = Callable[[str], CommandResult]

# Command used to read the version of each crypto runtime. Many of these print
# to stderr, which is why the runner's ``combined`` output is parsed.
_RUNTIME_VERSION_COMMANDS = {
    "openssh": "ssh -V 2>&1",
    "openssl": "openssl version 2>/dev/null",
    "jdk": "java -version 2>&1",
    "gnutls": "gnutls-cli --version 2>/dev/null",
    "libgcrypt": "libgcrypt-config --version 2>/dev/null",
    "botan": "botan version 2>/dev/null || botan --version 2>/dev/null",
    "nss": "nss-config --version 2>/dev/null",
}
_RUNTIME_VERSION_PARSERS = {
    "openssh": parse_openssh_version,
    "openssl": parse_openssl_version,
    "jdk": parse_java_version,
    "gnutls": parse_generic_version,
    "libgcrypt": parse_generic_version,
    "botan": parse_generic_version,
    "nss": parse_generic_version,
}


def _detect_runtime_version(
    runner: CommandRunner,
    runtime_key: str,
    cache: Dict[str, Optional[str]],
    binary_path: Optional[str] = None,
) -> Optional[str]:
    """Detect (and cache) the version string for a crypto runtime on the host.

    Go services embed their toolchain version in the binary, so for ``go`` the
    version is read per-binary via ``go version <binary>`` and cached by path.
    Other runtimes are cached by runtime key (one library per host).
    """
    # Go: per-binary build info (the version is in the binary, not a system tool).
    if runtime_key == "go":
        cache_key = f"go::{binary_path or ''}"
        if cache_key in cache:
            return cache[cache_key]
        version: Optional[str] = None
        if binary_path:
            try:
                # Preferred: `go version <binary>` (needs the go tool, reads the
                # embedded build info — works for binaries built by go >= 1.13).
                out = runner(f"go version {binary_path} 2>/dev/null").combined
                version = parse_go_buildinfo_version(out)
                if not version:
                    # Fallback: the runtime version string is embedded in EVERY
                    # Go binary. Read it directly with `strings` so detection
                    # works without the go tool and for older binaries whose
                    # build info `go version` cannot parse. Take the most
                    # frequent match (the runtime version dominates).
                    cmd = (
                        f"strings -n 6 {binary_path} 2>/dev/null | "
                        r"grep -aoE 'go1\.[0-9]+(\.[0-9]+)?' | "
                        "sort | uniq -c | sort -rn | head -1"
                    )
                    version = parse_go_buildinfo_version(runner(cmd).combined)
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning("go version detection failed: %s", exc)
        cache[cache_key] = version
        return version

    if runtime_key in cache:
        return cache[runtime_key]
    command = _RUNTIME_VERSION_COMMANDS.get(runtime_key)
    parser = _RUNTIME_VERSION_PARSERS.get(runtime_key)
    version = None
    if command and parser:
        try:
            version = parser(runner(command).combined)
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("runtime version detection failed for %s: %s", runtime_key, exc)
    cache[runtime_key] = version
    return version


def _pkg_version_of_library(runner: CommandRunner, sudo: str, so_path: str) -> Optional[str]:
    """Return the exact version of a shared library via the OS package manager.

    Works generically for ANY linked crypto library (Debian ``dpkg`` or RHEL
    ``rpm``), so a runtime whose own CLI is absent (e.g. GnuTLS without
    ``gnutls-cli``) still yields a precise version read from the package that
    owns the exact ``.so`` the process loaded.
    """
    if not so_path:
        return None
    # Debian/Ubuntu: which package owns the file, then that package's version.
    owner = runner(f"{sudo}dpkg -S {so_path} 2>/dev/null").combined
    pkg = owner.split(":", 1)[0].strip() if owner.strip() else ""
    if pkg:
        ver = runner(f"{sudo}dpkg-query -W -f='${{Version}}' {pkg} 2>/dev/null").combined
        v = parse_pkg_version(ver)
        if v:
            return v
    # RHEL/Fedora fallback.
    rpm = runner(f"{sudo}rpm -qf --qf '%{{VERSION}}' {so_path} 2>/dev/null").combined
    return parse_pkg_version(rpm)


def _resolve_service_runtime(
    runner: CommandRunner,
    sudo: str,
    svc,
    binary_path: Optional[str],
    version_cache: Dict[str, Optional[str]],
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Incearca sa afle runtime-ul/biblioteca criptografica reala a serviciului.

    Dupa ce avem un serviciu care asculta pe un port, nu este suficient sa stim
    doar portul sau numele procesului. Pentru remediere conteaza ce implementare
    criptografica foloseste procesul efectiv: OpenSSL, OpenSSH, GnuTLS, JDK,
    Go crypto etc.

    Ordinea de rezolvare este:
      1. mapare dupa numele procesului/binarului: sshd -> openssh, java -> jdk;
      2. citire /proc/<pid>/maps pentru librariile incarcate real in memorie;
      3. citire versiune runtime prin comanda specifica sau prin dpkg/rpm;
      4. fallback pentru binare statice, mai ales Go, unde versiunea poate fi
         inclusa in executabil.

    Returneaza (runtime_key, version, method):
      - runtime_key: cheie canonica, de exemplu "openssl" sau "openssh";
      - version: versiunea detectata, daca exista;
      - method: sursa concluziei: "name", "library", "binary" sau None.
    """
    # Prima incercare: mapare dupa numele procesului sau dupa numele binarului.
    # Exemple: `sshd` -> openssh, `nginx` -> openssl, `java` -> jdk.
    # Este rapid, dar nu este mereu suficient, pentru ca un proces poate avea un
    # nume generic sau poate incarca alta biblioteca decat ne asteptam.
    name_rt = map_process_to_runtime(svc.process_name, binary_path)

    # Cazuri speciale unde numele procesului este semnalul corect:
    # - sshd foloseste stiva OpenSSH pentru protocolul SSH;
    # - java foloseste stiva JDK/JSSE;
    # - Go poate fi compilat static si nu apare neaparat cu libssl in maps.
    if name_rt in ("openssh", "jdk", "go"):
        return name_rt, _detect_runtime_version(runner, name_rt, version_cache, binary_path), "name"

    # Pentru procesele cu PID, citim /proc/<pid>/maps. Fisierul asta arata
    # zonele de memorie mapate ale procesului, inclusiv librariile .so incarcate.
    # Aici putem vedea concret daca procesul are libssl.so, libcrypto.so,
    # libgnutls, libnss3 etc.
    maps_text = ""
    if getattr(svc, "pid", None):
        maps_text = runner(f"{sudo}cat /proc/{svc.pid}/maps 2>/dev/null").combined

    # Uneori procesul nu se numeste `java`, dar incarca libjvm.so. In cazul asta
    # runtime-ul criptografic relevant este tot JDK-ul.
    if "libjvm.so" in maps_text:
        return "jdk", _detect_runtime_version(runner, "jdk", version_cache, binary_path), "library"

    # Cautam in maps librarii criptografice cunoscute. Aceasta este verificarea
    # cea mai puternica pentru servicii TLS/DB/VPN, pentru ca se bazeaza pe ce
    # este incarcat efectiv in proces, nu doar pe numele serviciului.
    lib_rt = map_libraries_to_runtime(maps_text)
    if lib_rt:
        # Incercam sa aflam versiunea runtime-ului cu utilitarul propriu:
        # `openssl version`, `gnutls-cli --version`, `java -version` etc.
        # Cache-ul evita rularea repetata a aceleiasi comenzi pentru mai multe
        # servicii care folosesc aceeasi biblioteca.
        version = _detect_runtime_version(runner, lib_rt, version_cache, binary_path)
        if not version:
            # Daca utilitarul nu exista sau nu intoarce versiunea, luam calea
            # exacta a fisierului .so din maps si intrebam package managerul ce
            # pachet il detine. Pe Ubuntu/Debian se foloseste dpkg, pe RHEL rpm.
            so_path = find_library_path(maps_text, lib_rt)
            cache_key = f"pkg::{so_path}"
            if cache_key in version_cache:
                version = version_cache[cache_key]
            else:
                version = _pkg_version_of_library(runner, sudo, so_path) if so_path else None
                version_cache[cache_key] = version
        # Metoda spune cat de sigura este concluzia:
        # - "name" daca numele procesului si libraria duc la acelasi runtime;
        # - "library" daca libraria incarcata a clarificat runtime-ul.
        method = "name" if name_rt == lib_rt else "library"
        return lib_rt, version, method

    # Fallback: daca nu am putut folosi maps, dar numele procesului este cunoscut,
    # pastram maparea dupa nume. E mai putin precisa decat maps, dar e utila cand
    # nu avem sudo sau nu putem citi /proc/<pid>/maps.
    if name_rt:
        return name_rt, _detect_runtime_version(runner, name_rt, version_cache, binary_path), "name"

    # Ultimul fallback: pentru binare statice, mai ales Go, versiunea poate fi
    # inclusa in executabil si nu apare ca librarie shared object.
    if binary_path:
        gv = _detect_runtime_version(runner, "go", version_cache, binary_path)
        if gv:
            return "go", gv, "binary"

    return None, None, None


def inspect_host(
    runner: CommandRunner,
    host: str,
    network_ports: Optional[Iterable[Tuple[str, int]]] = None,
) -> HostInspectionReport:
    """
    primeste parametru un runner ce este conectat la gazda. vine din SSH: HostSshClient.run
    primeste network_ports, adica porturile vazute anterior de scanarea in retea.

    citeste /etc/os-release ca sa afle sistemul de operare si versiunea

    testeaza daca poate folosi sudo -n. daca da, ruleaza comenzile cu sudo, daca nu, ruleaza fara sudo
    ss -p afiseaza pid-ul procesului doar cu drepturi suficiente.

    dupa rulam:
        ss -tlnp pentru servicii tcp ce asculta
        ss -ulnp pentru servicii udp ce asculta
    
    pentru fiecare serviciu, daca are un pid o sa citim:
        /proc/<pid>/exe ca sa aflam binarul real al procesului
        /proc/<pid>/cmdline ca sa aflam fisierele de configurare active

    parse_readlink este functia mica ce curata output-ul de la:
        readlink -f /proc/<pid>/exe
    Practic imi intoarce path-ul executabilului real, de exemplu /usr/sbin/sshd.
    Daca nu exista output valid, intoarce None.

    extract_config_paths_from_cmdline primeste continutul din /proc/<pid>/cmdline.
    In /proc, argumentele procesului sunt separate prin caracter NUL, nu prin
    spatii normale. Functia transforma acest continut intr-o lista de argumente
    si cauta fisiere de configurare transmise prin -c, -f, --config,
    --config-file sau path-uri care se termina in .conf/.cnf/.cfg/.ini.

    apelez _resolve_service_runtime ca sa incercam sa aflam biblioteca folosita.
        din numele procesului ex. sshd -> OpenSSH
        din librariile incarcate in maps /proc/pid/maps ex libssl.so -> OpenSSL
        din binar, cazuri precum GO
        din pachetul sistemului cu dpkg/rpm daca runtime-ul nu poate raporta versiunea direct.
    
    construiesc un ServiceInspection pentru fiecare serviciu/port in parte cu:
        port/protocol
        proces
        binar
        ...
    """

    #facem perechi de porturi si protocoale gasite de scanarea de retea
    known: Set[Tuple[str, int]] = {
        (proto.lower(), int(port)) for proto, port in (network_ports or [])
    }

    #vad ce sistem de operare are gazda.
    os_name, os_version = parse_os_release(runner("cat /etc/os-release 2>/dev/null").combined)

    #vad daca am drepturi de sudo.
    sudo = "sudo -n " if runner("sudo -n true 2>/dev/null").exit_status == 0 else ""


    #enumerez serviciile tcp si udp de pe gazda.
    listening = []
    listening += parse_ss_output(runner(f"{sudo}ss -tlnp 2>/dev/null").combined, "tcp")
    listening += parse_ss_output(runner(f"{sudo}ss -ulnp 2>/dev/null").combined, "udp")

    version_cache: Dict[str, Optional[str]] = {}
    services: List[ServiceInspection] = []

    for svc in listening:
        binary_path: Optional[str] = None
        config_paths: List[str] = []
        if svc.pid:

            #leg portul de executabilul real cu /proc/pid/exe.
            # /proc/<pid>/exe este un symlink special catre binarul procesului.
            # readlink -f rezolva symlink-ul, iar parse_readlink curata output-ul
            # si intoarce un path simplu sau None.
            binary_path = parse_readlink(
                runner(f"{sudo}readlink -f /proc/{svc.pid}/exe 2>/dev/null").combined
            )

            #cmdline contine comanda exacta cu care a pornit procesul.
            #extract_config_paths_from_cmdline cauta in argumente fisierele de
            #configurare active
            cmdline = runner(f"{sudo}cat /proc/{svc.pid}/cmdline 2>/dev/null").combined
            config_paths = extract_config_paths_from_cmdline(cmdline)

        runtimes: List[RuntimeInfo] = []


        #determin biblioteca criptografica a serviciului.
        #_resolve_service_runtime combina mai multe indicii: numele procesului,
        #binarul real, librariile incarcate in /proc/<pid>/maps si versiunea
        #pachetului sistemului. Rezultatul e runtime_key + version + metoda prin
        #care a fost dedus runtime-ul.
        runtime_key, version, method = _resolve_service_runtime(
            runner, sudo, svc, binary_path, version_cache
        )
        if runtime_key:
            #stochez runtime-ul intr-o forma mai buna, openssl, openssh etc. pentru ca 
            #faza urmatoare de raportare sa decida mai usor remedierea.
            runtimes.append(
                RuntimeInfo(name=runtime_key, version=version, binary_path=binary_path)
            )

        notes: List[str] = []
        if svc.pid is None:
            #ne trb pid-ul sa intram in /proc/pid, deci nu putem confirma executabilul sau altceva fara el
            notes.append("Process details unavailable (insufficient privileges for ss).")
        if method == "library":
            #runtime-ul este dedus din librariile pe care procesul le are incarcate in memorie
            notes.append(
                f"Runtime '{runtime_key}' inferred from the libraries loaded by "
                f"process '{svc.process_name}'."
            )
        elif method == "binary":
            #pentru binare statice (go), versiunea se poate extrage din informatiile de build ale executabilului
            notes.append(
                f"Runtime '{runtime_key}' read from the service binary."
            )
        elif runtime_key is None and svc.process_name:
            #nu are regula de mapare catre o biblioteca criptografica cunoscuta
            notes.append(f"No crypto runtime mapping for process '{svc.process_name}'.")

        #fac rezultatu pentru serviciul curent. 
        services.append(
            ServiceInspection(
                port=svc.port,
                protocol=svc.protocol,
                process_name=svc.process_name,
                binary_path=binary_path,
                exposure=svc.exposure,
                discovered_by_network_scan=(svc.protocol, svc.port) in known,
                runtimes=runtimes,
                config_paths=config_paths,
                notes=notes,
            )
        )

    #raportul final e o structura de date. functia asta e responsabila de colectare si normalizare.
    return HostInspectionReport(
        host=host,
        reachable=True,
        os_name=os_name,
        os_version=os_version,
        services=services,
    )


def inspect_host_with_credentials(
    credentials: SshCredentials,
    network_ports: Optional[Iterable[Tuple[str, int]]] = None,
) -> HostInspectionReport:
    """Connect over SSH with the given credentials and run :func:`inspect_host`.

    On connection/authentication failure, returns a report with
    ``reachable=False`` and the error message — the caller (Celery task) decides
    how to record it.
    """
    try:
        with HostSshClient(credentials) as client:
            return inspect_host(client.run, credentials.host, network_ports)
    except Exception as exc:
        logger.warning("credentialed inspection failed for %s: %s", credentials.host, exc)
        return HostInspectionReport(
            host=credentials.host,
            reachable=False,
            error=str(exc),
        )
