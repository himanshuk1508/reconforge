"""Passive TLS handshake inspection for service identification.

The inspector opens a TLS connection, captures handshake metadata, and closes it
immediately. It sends no application data. Certificate verification is attempted
first; when the certificate is untrusted (self-signed, expired, or a hostname
mismatch), a second unverified handshake classifies the endpoint as TLS without
vouching for the certificate.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class TlsCertificate:
    """A bounded summary of the peer certificate."""

    subject: str | None = None
    issuer: str | None = None
    serial: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    sans: tuple[str, ...] = ()
    fingerprint_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class TlsProbe:
    """Outcome of one TLS handshake attempt."""

    address: str
    port: int
    detected: bool = False
    trusted: bool = False
    protocol: str | None = None
    cipher: str | None = None
    bits: int | None = None
    alpn: str | None = None
    certificate: TlsCertificate | None = None
    chain_sha256: tuple[str, ...] = ()
    certificate_error: str | None = None
    error: str | None = None
    elapsed_ms: float = 0.0


class TlsInspector:
    """Capture handshake metadata without sending application data."""

    async def inspect(
        self,
        address: str,
        port: int,
        *,
        server_hostname: str,
        timeout_s: float,
    ) -> TlsProbe:
        """Probe one validated address/port pair for a TLS handshake."""

        try:
            normalized = str(ipaddress.ip_address(address.strip().strip("[]")))
        except ValueError as exc:
            raise ValueError(f"TLS probes require an IP literal: {address!r}") from exc
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("TLS probe port must be between 1 and 65535")
        if not server_hostname or len(server_hostname) > 253:
            raise ValueError("TLS probe server_hostname must be a short, non-empty name")
        if timeout_s <= 0:
            raise ValueError("TLS probe timeout must be positive")

        started = time.monotonic()
        try:
            return await self._handshake(
                normalized,
                port,
                server_hostname=server_hostname,
                timeout_s=timeout_s,
                started=started,
                verify=True,
            )
        except ssl.SSLCertVerificationError as exc:
            try:
                return await self._handshake(
                    normalized,
                    port,
                    server_hostname=server_hostname,
                    timeout_s=timeout_s,
                    started=started,
                    verify=False,
                    certificate_error=_verify_error(exc),
                )
            except TimeoutError:
                return self._failure(normalized, port, started, "timeout")
            except ssl.SSLError as retry:
                return self._failure(
                    normalized,
                    port,
                    started,
                    f"tls: {retry.reason or type(retry).__name__}",
                )
            except OSError as retry:
                return self._failure(normalized, port, started, type(retry).__name__)
        except TimeoutError:
            return self._failure(normalized, port, started, "timeout")
        except ssl.SSLError as exc:
            return self._failure(
                normalized, port, started, f"tls: {exc.reason or type(exc).__name__}"
            )
        except OSError as exc:
            return self._failure(normalized, port, started, type(exc).__name__)

    async def _handshake(
        self,
        address: str,
        port: int,
        *,
        server_hostname: str,
        timeout_s: float,
        started: float,
        verify: bool,
        certificate_error: str | None = None,
    ) -> TlsProbe:
        context = ssl.create_default_context() if verify else _unverified_context()
        writer: asyncio.StreamWriter | None = None
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    address,
                    port,
                    ssl=context,
                    server_hostname=server_hostname,
                    ssl_handshake_timeout=timeout_s,
                ),
                timeout=timeout_s,
            )
            if writer is None:
                raise OSError("TLS handshake completed without a stream")
            ssl_object: Any = writer.get_extra_info("ssl_object")
            if ssl_object is None:
                raise OSError("TLS handshake completed without an SSL object")
            cipher = ssl_object.cipher()
            certificate = _peer_certificate(ssl_object)
            return TlsProbe(
                address=address,
                port=port,
                detected=True,
                trusted=verify,
                protocol=ssl_object.version(),
                cipher=cipher[0] if cipher else None,
                bits=cipher[2] if cipher else None,
                alpn=ssl_object.selected_alpn_protocol(),
                certificate=certificate,
                chain_sha256=_chain(ssl_object),
                certificate_error=certificate_error,
                elapsed_ms=_elapsed_ms(started),
            )
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(OSError):
                    await writer.wait_closed()

    def _failure(self, address: str, port: int, started: float, error: str) -> TlsProbe:
        return TlsProbe(
            address=address,
            port=port,
            error=error,
            elapsed_ms=_elapsed_ms(started),
        )


def _unverified_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _verify_error(exc: ssl.SSLCertVerificationError) -> str:
    message = getattr(exc, "verify_message", None)
    if isinstance(message, str) and message:
        return message
    if len(exc.args) > 1 and isinstance(exc.args[1], str):
        return exc.args[1]
    return type(exc).__name__


def _certificate(cert: Any, der: Any = None) -> TlsCertificate | None:
    fingerprint = _fingerprint(der)
    if not isinstance(cert, dict) or not cert:
        return TlsCertificate(fingerprint_sha256=fingerprint) if fingerprint else None
    return TlsCertificate(
        subject=_common_name(cert.get("subject")),
        issuer=_common_name(cert.get("issuer")),
        serial=str(cert["serialNumber"]) if cert.get("serialNumber") is not None else None,
        not_before=_cert_time(cert.get("notBefore")),
        not_after=_cert_time(cert.get("notAfter")),
        sans=_subject_alt_names(cert.get("subjectAltName")),
        fingerprint_sha256=fingerprint,
    )


def _peer_certificate(ssl_object: Any) -> TlsCertificate | None:
    try:
        cert = ssl_object.getpeercert()
    except (ssl.SSLError, ValueError):
        cert = {}
    try:
        der = ssl_object.getpeercert(binary_form=True)
    except (TypeError, ssl.SSLError, ValueError):
        der = None
    return _certificate(cert, der)


def _fingerprint(der: Any) -> str | None:
    if isinstance(der, bytes) and der:
        return hashlib.sha256(der).hexdigest()
    return None


def _chain(ssl_object: Any) -> tuple[str, ...]:
    """Return SHA-256 fingerprints of the presented chain when available."""

    get_chain = getattr(ssl_object, "get_unverified_chain", None)
    if not callable(get_chain):
        return ()
    try:
        chain = get_chain()
    except (ssl.SSLError, ValueError, OSError):
        return ()
    if not isinstance(chain, list | tuple):
        return ()
    fingerprints: list[str] = []
    for item in chain:
        try:
            der = item.public_bytes()
        except (AttributeError, ValueError, TypeError):
            continue
        fingerprint = _fingerprint(der)
        if fingerprint is not None and fingerprint not in fingerprints:
            fingerprints.append(fingerprint)
    return tuple(fingerprints)


def _common_name(name: Any) -> str | None:
    if not isinstance(name, tuple):
        return None
    for group in name:
        if not isinstance(group, tuple):
            continue
        for attribute in group:
            if (
                isinstance(attribute, tuple)
                and len(attribute) == 2
                and attribute[0] == "commonName"
            ):
                value = str(attribute[1])
                return value if len(value) <= 253 else None
    return None


def _subject_alt_names(entries: Any) -> tuple[str, ...]:
    if not isinstance(entries, tuple):
        return ()
    names: list[str] = []
    for entry in entries:
        if not isinstance(entry, tuple) or len(entry) != 2:
            continue
        kind, value = entry
        rendered = f"{kind}:{value}"
        if len(rendered) <= 512 and rendered not in names:
            names.append(rendered)
    return tuple(names)


def _cert_time(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        seconds = ssl.cert_time_to_seconds(value)
    except (ValueError, OverflowError):
        return value if len(value) <= 64 else None
    try:
        return datetime.fromtimestamp(seconds, tz=UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return value


def _elapsed_ms(started: float) -> float:
    return round((time.monotonic() - started) * 1000.0, 3)


__all__ = ["TlsCertificate", "TlsInspector", "TlsProbe"]
