from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import ssl
from typing import Iterable, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID

from .target_parser import Target


@dataclass(frozen=True)
class CertificateSource:
    target: Target
    port: int
    protocol: str
    service: str
    source: str
    cert_pem: str


@dataclass(frozen=True)
class CertificateDetails:
    cert_sha256: str
    subject: str
    issuer: str
    serial_number: str
    not_before: str
    not_after: str
    signature_algorithm: str
    public_key_type: str
    public_key_bits: Optional[int]
    san: List[str]
    is_self_signed: bool
    is_expired: bool
    days_to_expiry: Optional[int]
    metadata: dict[str, str | int | bool | list[str]]


@dataclass(frozen=True)
class CertificateAnalysisResult:
    target: Target
    port: int
    protocol: str
    service: str
    source: str
    cert_sha256: str
    subject: str
    issuer: str
    serial_number: str
    not_before: str
    not_after: str
    signature_algorithm: str
    public_key_type: str
    public_key_bits: Optional[int]
    san: List[str]
    is_self_signed: bool
    is_expired: bool
    days_to_expiry: Optional[int]
    metadata: dict[str, str | int | bool | list[str]]
    error: Optional[str]
    cert_pem: Optional[str]


@dataclass
class CertificateAnalysisReport:
    results: List[CertificateAnalysisResult] = field(default_factory=list)


def _parse_certificate(cert_pem: str) -> CertificateDetails | None:
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    except Exception:
        return None

    now = datetime.now(timezone.utc)
    if hasattr(cert, "not_valid_before_utc"):
        not_before = cert.not_valid_before_utc
    else:
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
    if hasattr(cert, "not_valid_after_utc"):
        not_after = cert.not_valid_after_utc
    else:
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)

    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    serial_number = hex(cert.serial_number)

    if cert.signature_hash_algorithm is not None:
        signature_algorithm = cert.signature_hash_algorithm.name
    else:
        # EdDSA schemes (Ed25519 / Ed448) are "pure" — they hash internally and
        # expose no separate signature_hash_algorithm, so the attribute is None.
        # The scheme is defined by the signature OID itself; derive it from there
        # instead of falling back to "unknown" (which mislabels a modern, strong
        # Ed448/Ed25519 certificate as an unclassifiable primitive).
        _sig_oid = cert.signature_algorithm_oid.dotted_string
        signature_algorithm = {
            "1.3.101.112": "Ed25519",
            "1.3.101.113": "Ed448",
        }.get(
            _sig_oid,
            getattr(cert.signature_algorithm_oid, "_name", None) or f"oid:{_sig_oid}",
        )

    public_key = cert.public_key()
    public_key_type = type(public_key).__name__
    public_key_bits: Optional[int] = None
    if isinstance(public_key, rsa.RSAPublicKey):
        public_key_type = "RSA"
        public_key_bits = public_key.key_size
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key_type = "EC"
        public_key_bits = public_key.key_size
    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        public_key_type = "Ed25519"
    elif isinstance(public_key, ed448.Ed448PublicKey):
        public_key_type = "Ed448"

    san: List[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for name in ext.value:
            san.append(str(name.value))
    except Exception:
        san = []

    key_usage_list: List[str] = []
    try:
        key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if key_usage.digital_signature:
            key_usage_list.append("digital_signature")
        if key_usage.content_commitment:
            key_usage_list.append("content_commitment")
        if key_usage.key_encipherment:
            key_usage_list.append("key_encipherment")
        if key_usage.data_encipherment:
            key_usage_list.append("data_encipherment")
        if key_usage.key_agreement:
            key_usage_list.append("key_agreement")
        if key_usage.key_cert_sign:
            key_usage_list.append("key_cert_sign")
        if key_usage.crl_sign:
            key_usage_list.append("crl_sign")
        if key_usage.encipher_only:
            key_usage_list.append("encipher_only")
        if key_usage.decipher_only:
            key_usage_list.append("decipher_only")
    except Exception:
        key_usage_list = []

    extended_key_usage_list: List[str] = []
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        for item in eku:
            if isinstance(item, ExtendedKeyUsageOID):
                extended_key_usage_list.append(item._name or item.dotted_string)
            else:
                extended_key_usage_list.append(item.dotted_string)
    except Exception:
        extended_key_usage_list = []

    is_ca = False
    try:
        basic_constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bool(basic_constraints.ca)
    except Exception:
        is_ca = False

    ocsp_urls: List[str] = []
    ca_issuers: List[str] = []
    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
        for desc in aia:
            if desc.access_method == x509.AuthorityInformationAccessOID.OCSP:
                ocsp_urls.append(desc.access_location.value)
            if desc.access_method == x509.AuthorityInformationAccessOID.CA_ISSUERS:
                ca_issuers.append(desc.access_location.value)
    except Exception:
        ocsp_urls = []
        ca_issuers = []

    is_self_signed = subject == issuer
    is_expired = now > not_after
    days_to_expiry = (not_after - now).days

    is_wildcard = any(entry.startswith("*.") for entry in san) or "CN=*" in subject
    weak_signature = signature_algorithm.lower() in {"md5", "sha1"}
    weak_key = False
    if public_key_type == "RSA" and public_key_bits is not None:
        weak_key = public_key_bits < 2048
    if public_key_type == "EC" and public_key_bits is not None:
        weak_key = public_key_bits < 224

    cert_sha256 = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()

    return CertificateDetails(
        cert_sha256=cert_sha256,
        subject=subject,
        issuer=issuer,
        serial_number=serial_number,
        not_before=not_before.isoformat(),
        not_after=not_after.isoformat(),
        signature_algorithm=signature_algorithm,
        public_key_type=public_key_type,
        public_key_bits=public_key_bits,
        san=san,
        is_self_signed=is_self_signed,
        is_expired=is_expired,
        days_to_expiry=days_to_expiry,
        metadata={
            "san_count": len(san),
            "key_usage": key_usage_list,
            "extended_key_usage": extended_key_usage_list,
            "is_ca": is_ca,
            "is_wildcard": is_wildcard,
            "weak_signature": weak_signature,
            "weak_key": weak_key,
            "ocsp": ocsp_urls,
            "ca_issuers": ca_issuers,
        },
    )


def analyze_certificates(sources: Iterable[CertificateSource]) -> CertificateAnalysisReport:
    report = CertificateAnalysisReport()
    for source in sources:
        parsed = _parse_certificate(source.cert_pem)
        if not parsed:
            report.results.append(
                CertificateAnalysisResult(
                    target=source.target,
                    port=source.port,
                    protocol=source.protocol,
                    service=source.service,
                    source=source.source,
                    cert_sha256="",
                    subject="",
                    issuer="",
                    serial_number="",
                    not_before="",
                    not_after="",
                    signature_algorithm="",
                    public_key_type="",
                    public_key_bits=None,
                    san=[],
                    is_self_signed=False,
                    is_expired=False,
                    days_to_expiry=None,
                    metadata={},
                    error="invalid_certificate",
                    cert_pem=source.cert_pem,
                )
            )
            continue
        report.results.append(
            CertificateAnalysisResult(
                target=source.target,
                port=source.port,
                protocol=source.protocol,
                service=source.service,
                source=source.source,
                cert_sha256=parsed.cert_sha256,
                subject=parsed.subject,
                issuer=parsed.issuer,
                serial_number=parsed.serial_number,
                not_before=parsed.not_before,
                not_after=parsed.not_after,
                signature_algorithm=parsed.signature_algorithm,
                public_key_type=parsed.public_key_type,
                public_key_bits=parsed.public_key_bits,
                san=parsed.san,
                is_self_signed=parsed.is_self_signed,
                is_expired=parsed.is_expired,
                days_to_expiry=parsed.days_to_expiry,
                metadata=parsed.metadata,
                error=None,
                cert_pem=source.cert_pem,
            )
        )
    return report


def collect_certificate_sources(
    target: Target,
    *,
    tls_results: Iterable,
    starttls_results: Iterable,
    db_crypto_results: Iterable,
    mqtt_results: Iterable,
    other_results: Iterable,
) -> List[CertificateSource]:
    sources: List[CertificateSource] = []
    # Dedup key: (port, protocol, source_label, cert_sha256) — avoids
    # creating N identical CertificateSource objects when TLS cipher
    # enumeration returns N results for the same port/cert.
    # We compute SHA-256 from the PEM to normalise encoding differences
    # between Python ssl and openssl CLI.
    seen: set[tuple[int, str, str, str]] = set()

    def _pem_fingerprint(cert_pem: str) -> str:
        """Compute SHA-256 of the DER bytes inside a PEM certificate."""
        try:
            der = ssl.PEM_cert_to_DER_cert(cert_pem)
            return hashlib.sha256(der).hexdigest()
        except Exception:
            return hashlib.sha256(cert_pem.encode()).hexdigest()

    def _add(port: int, protocol: str, service: str,
             source: str, cert_pem: str) -> None:
        fp = _pem_fingerprint(cert_pem)
        key = (port, protocol, source, fp)
        if key in seen:
            return
        seen.add(key)
        sources.append(
            CertificateSource(
                target=target,
                port=port,
                protocol=protocol,
                service=service,
                source=source,
                cert_pem=cert_pem,
            )
        )

    for result in tls_results:
        if result.cert_pem:
            _add(result.port, "tcp", "tls", "tls_analysis", result.cert_pem)
    for result in starttls_results:
        if result.cert_pem:
            _add(result.port, "tcp", result.service, "starttls_analysis",
                 result.cert_pem)
    for result in db_crypto_results:
        if result.cert_pem:
            _add(result.port, "tcp", result.service, "db_crypto_analysis",
                 result.cert_pem)
    for result in mqtt_results:
        if result.cert_pem:
            _add(result.port, "tcp", result.service, "mqtt_analysis",
                 result.cert_pem)
    for result in other_results:
        if result.cert_pem:
            _add(result.port, result.protocol, result.service,
                 "other_services", result.cert_pem)

    return sources
