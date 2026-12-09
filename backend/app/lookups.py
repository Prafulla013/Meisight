import asyncio
from datetime import UTC
from datetime import datetime

import dns.asyncresolver
import dns.exception
import dns.resolver
import whoisit

from app.schemas import DomainProfile

DNS_LIFETIME = 2.5

REGISTRY_TIMEOUT = 6.0


async def query(resolver, name: str, record_type: str) -> list[str] | None:
    try:
        answer = await resolver.resolve(name, record_type)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    except (dns.exception.DNSException, OSError):
        return None
    return [record.to_text() for record in answer]


async def add_dns_records(profile: DomainProfile) -> None:
    try:
        resolver = dns.asyncresolver.Resolver()
    except (dns.exception.DNSException, OSError):
        profile.dns_status = "unavailable"
        return
    resolver.lifetime = DNS_LIFETIME
    name = profile.registrable
    servers, mail, text, authority = await asyncio.gather(
        query(resolver, name, "NS"),
        query(resolver, name, "MX"),
        query(resolver, name, "TXT"),
        query(resolver, name, "CAA"),
    )
    answers = [servers, mail, text, authority]
    if all(answer is None for answer in answers):
        profile.dns_status = "unavailable"
        return
    profile.dns_status = "partial" if None in answers else "ok"
    profile.name_servers = sorted(server.rstrip(".") for server in servers or [])
    profile.mail_servers = sorted(record.rstrip(".") for record in mail or [])
    if text is not None:
        profile.has_spf = any("v=spf1" in record for record in text)
    if authority is not None:
        profile.has_caa = bool(authority)


async def fetch_registration(domain: str) -> dict:
    if not whoisit.is_bootstrapped():
        await whoisit.bootstrap_async()
    return await whoisit.domain_async(domain)


async def add_registration(profile: DomainProfile) -> None:
    try:
        record = await asyncio.wait_for(fetch_registration(profile.registrable), REGISTRY_TIMEOUT)
        registered = record.get("registration_date")
        if registered:
            if registered.tzinfo is None:
                registered = registered.replace(tzinfo=UTC)
            profile.registered_on = registered.date().isoformat()
            profile.age_days = (datetime.now(UTC) - registered).days
        registrars = record.get("entities", {}).get("registrar", [])
        if registrars:
            profile.registrar = registrars[0].get("name")
        profile.registry_status = "ok"
    except Exception:
        profile.registry_status = "unavailable"


async def enrich(profile: DomainProfile) -> None:
    await asyncio.gather(
        add_dns_records(profile),
        add_registration(profile),
    )
