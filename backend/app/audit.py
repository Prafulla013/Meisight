import asyncio
import time
from datetime import UTC
from datetime import datetime
from urllib.parse import urlsplit

from app.certificates import inspect_certificate
from app.checks.address import check_disposition
from app.checks.address import check_redirects
from app.checks.address import check_url
from app.checks.connection import check_certificate
from app.checks.connection import check_domain_age
from app.checks.connection import check_plain_http
from app.checks.cookies import check_cookies
from app.checks.headers import check_headers
from app.checks.page import check_page
from app.fetcher import Journey
from app.fetcher import follow
from app.lookups import enrich
from app.prevention import attach_steps
from app.prevention import top_steps
from app.schemas import AuditReport
from app.schemas import AuditRequest
from app.schemas import Certificate
from app.schemas import DomainProfile
from app.schemas import Finding
from app.scoring import assess_hardening
from app.scoring import assess_scam
from app.scoring import explain
from app.scoring import rank
from app.targets import BlockedTarget
from app.targets import UnresolvedTarget
from app.targets import ascii_host
from app.targets import literal_address
from app.targets import official_brand
from app.targets import registrable_domain
from app.targets import resolve_target


def host_of(url: str) -> str:
    try:
        return ascii_host(urlsplit(url).hostname or "")
    except (UnresolvedTarget, ValueError):
        return ""


def unique(findings: list[Finding]) -> list[Finding]:
    seen = {}
    for finding in findings:
        seen.setdefault(finding.id, finding)
    return list(seen.values())


async def certificate_for(url: str, allow_local: bool) -> Certificate | None:
    if not url.startswith("https://"):
        return None
    try:
        target = await resolve_target(url, allow_local)
    except (BlockedTarget, UnresolvedTarget):
        return None
    return await inspect_certificate(target)


async def profile_for(journey: Journey) -> DomainProfile:
    host = host_of(journey.final_url)
    profile = DomainProfile(registrable=registrable_domain(host), official_brand=official_brand(host))
    public_name = "." in host and not literal_address(host)
    if public_name and journey.page and not host.endswith((".local", ".localhost", ".internal")):
        await enrich(profile)
    return profile


def address_findings(journey: Journey) -> list[Finding]:
    urls = [hop.url for hop in journey.hops]
    findings = []
    for url in urls:
        normalized = url.replace(urlsplit(url).hostname or "", host_of(url), 1)
        findings += check_url(normalized)
    findings += check_redirects(urls)
    return findings


def page_findings(journey: Journey) -> list[Finding]:
    page = journey.page
    if not page:
        return []
    secure = page.url.startswith("https://")
    disposition = page.headers.get("content-disposition", "")
    return [
        *check_plain_http(page.url),
        *check_headers(page.headers, page.html, secure),
        *check_cookies(journey.cookies),
        *check_disposition(page.url, disposition),
        *check_page(page.html, page.url),
    ]


async def run_audit(request: AuditRequest) -> AuditReport:
    started = time.monotonic()
    journey = await follow(request.url, request.allow_local)
    if journey.blocked and len(journey.hops) == 1:
        raise BlockedTarget(journey.blocked)

    final_url = journey.final_url
    certificate, profile = await asyncio.gather(
        certificate_for(final_url, request.allow_local),
        profile_for(journey),
    )

    findings = address_findings(journey) + page_findings(journey)
    if certificate and journey.page:
        findings += check_certificate(certificate)
    findings += check_domain_age(profile)
    if journey.blocked:
        findings.append(
            Finding(
                id="blocked-redirect",
                category="address",
                severity="critical",
                title="Redirects somewhere unsafe to follow",
                detail=(
                    "Links that point into private networks or odd schemes are a sign of an attack. "
                    "Meisight refused to follow this one."
                ),
                evidence=journey.blocked,
                owasp="A10:2021 Server-Side Request Forgery",
                cwe="CWE-918",
                scam_weight=40,
            )
        )
    findings = rank(unique(findings))
    attach_steps(findings)

    reachable = journey.page is not None
    status = journey.page.status if journey.page else None
    problem = journey.failure or journey.blocked
    scam = assess_scam(findings, profile.official_brand is not None)
    hardening = assess_hardening(findings, reachable)
    summary, reasons = explain(scam, hardening, findings, profile.official_brand, problem, status)

    return AuditReport(
        requested_url=journey.hops[0].url,
        final_url=final_url,
        scanned_at=datetime.now(UTC).isoformat(timespec="seconds"),
        duration_ms=round((time.monotonic() - started) * 1000),
        reachable=reachable,
        status_code=status,
        scam=scam,
        hardening=hardening,
        summary=summary,
        reasons=reasons,
        prevention=top_steps(findings),
        hops=journey.hops,
        certificate=certificate,
        domain=profile,
        findings=findings,
    )
