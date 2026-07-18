from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import re
from typing import Iterable, List, Set, Tuple, Union


@dataclass(frozen=True)
class Target:
    value: Union[ipaddress.IPv4Address, str]
    kind: str
    source: str


_IP_RANGE_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$"
)
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.-]+$")


def _tokenize(raw_input: str) -> List[str]:
    tokens: List[str] = []
    for chunk in raw_input.split(","):
        for token in chunk.split():
            token = token.strip()
            if token:
                tokens.append(token)
    return tokens


def _looks_like_ipv4(token: str) -> bool:
    return bool(re.fullmatch(r"[0-9.]+", token))


def _dedup_key(value: Union[ipaddress.IPv4Address, str]) -> Tuple[str, str]:
    if isinstance(value, ipaddress.IPv4Address):
        return ("ip", str(value))
    return ("hostname", value.lower())


def parse_targets(raw_input: str, *, allow_hostnames: bool = True) -> List[Target]:
    """
    Parse user input into a deduplicated list of Targets.

    Supported tokens:
    - CIDR: 10.0.10.0/24
    - Range: 10.0.20.0-10.0.30.0 (inclusive)
    - IPv4: 10.30.0.30
    - Hostname: example.internal (kept as hostname)
    """
    if not raw_input or not raw_input.strip():
        return []

    tokens = _tokenize(raw_input)
    targets: List[Target] = []
    seen: Set[Tuple[str, str]] = set()
    invalid: List[str] = []

    for token in tokens:
        if "/" in token:
            try:
                network = ipaddress.IPv4Network(token, strict=False)
            except ValueError:
                invalid.append(token)
                continue

            for address in network.hosts():
                key = _dedup_key(address)
                if key in seen:
                    continue
                seen.add(key)
                targets.append(Target(value=address, kind="cidr", source=token))
            continue

        range_match = _IP_RANGE_RE.match(token)
        if range_match:
            try:
                start = ipaddress.IPv4Address(range_match.group(1))
                end = ipaddress.IPv4Address(range_match.group(2))
            except ValueError:
                invalid.append(token)
                continue

            if int(start) > int(end):
                start, end = end, start

            for address_int in range(int(start), int(end) + 1):
                address = ipaddress.IPv4Address(address_int)
                key = _dedup_key(address)
                if key in seen:
                    continue
                seen.add(key)
                targets.append(Target(value=address, kind="range", source=token))
            continue

        try:
            address = ipaddress.IPv4Address(token)
        except ValueError:
            if allow_hostnames and _HOSTNAME_RE.fullmatch(token) and not _looks_like_ipv4(token):
                key = _dedup_key(token)
                if key not in seen:
                    seen.add(key)
                    targets.append(Target(value=token, kind="hostname", source=token))
            else:
                invalid.append(token)
            continue

        key = _dedup_key(address)
        if key not in seen:
            seen.add(key)
            targets.append(Target(value=address, kind="ip", source=token))

    if invalid:
        raise ValueError(f"Invalid targets: {', '.join(invalid)}")

    return targets


def targets_to_json(targets: Iterable[Target]) -> str:
    payload = [
        {"value": str(target.value), "kind": target.kind, "source": target.source}
        for target in targets
    ]
    return json.dumps(payload, indent=2)
