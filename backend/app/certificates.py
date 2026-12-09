import asyncio
import os
import socket
import ssl
import tempfile
from datetime import UTC
from datetime import datetime

from app.fetcher import lenient_context
from app.schemas import Certificate
from app.targets import Target

HANDSHAKE_TIMEOUT = 5.0


def handshake(target: Target, context: ssl.SSLContext, binary: bool):
    with socket.create_connection((target.address, target.port), timeout=HANDSHAKE_TIMEOUT) as raw:
        with context.wrap_socket(raw, server_hostname=target.host) as secure:
            certificate = secure.getpeercert(binary_form=binary)
            return certificate, secure.version(), secure.cipher()


def decode_der(der: bytes) -> dict:
    handle, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(handle, "w") as file:
            file.write(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(path)
    finally:
        os.unlink(path)


def distinguished_name(entries) -> str:
    fields = dict(pair for group in entries for pair in group)
    names = [fields.get("commonName"), fields.get("organizationName")]
    return ", ".join(name for name in names if name) or "Not stated"


def describe(details: dict, report: Certificate) -> None:
    report.subject = distinguished_name(details.get("subject", ()))
    report.issuer = distinguished_name(details.get("issuer", ()))
    report.san = [value for _, value in details.get("subjectAltName", ())]
    if "notAfter" in details:
        seconds = ssl.cert_time_to_seconds(details["notAfter"])
        expires = datetime.fromtimestamp(seconds, UTC)
        report.expires_on = expires.date().isoformat()
        report.days_remaining = (expires - datetime.now(UTC)).days


def inspect(target: Target) -> Certificate:
    report = Certificate()
    try:
        details, protocol, cipher = handshake(target, ssl.create_default_context(), binary=False)
        report.trusted = True
    except (ssl.SSLError, OSError) as error:
        report.error = getattr(error, "verify_message", None) or str(error)
        try:
            der, protocol, cipher = handshake(target, lenient_context(), binary=True)
            details = decode_der(der)
        except (ssl.SSLError, OSError, ValueError, AttributeError):
            return report
    report.protocol = protocol
    report.cipher = cipher[0] if cipher else None
    describe(details, report)
    return report


async def inspect_certificate(target: Target) -> Certificate:
    return await asyncio.to_thread(inspect, target)
