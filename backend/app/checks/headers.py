import re

import httpx
from bs4 import BeautifulSoup

from app import rules
from app.schemas import Finding
from app.snippets import FIXES

MISCONFIGURATION = "A05:2021 Security Misconfiguration"


def header_finding(
    key: str,
    severity: str,
    title: str,
    detail: str,
    evidence: str,
    cwe: str,
    penalty: int,
    fix: str,
    category: str = "headers",
) -> Finding:
    return Finding(
        id=key,
        category=category,
        severity=severity,
        title=title,
        detail=detail,
        evidence=evidence,
        owasp=MISCONFIGURATION,
        cwe=cwe,
        hardening_penalty=penalty,
        fixes=FIXES[fix],
    )


def parse_policy(policy: str) -> dict[str, list[str]]:
    directives = {}
    for chunk in policy.split(";"):
        tokens = chunk.split()
        if tokens:
            directives.setdefault(tokens[0].lower(), [token.lower() for token in tokens[1:]])
    return directives


def policy_weaknesses(directives: dict[str, list[str]]) -> dict[str, tuple[str, str, int]]:
    weaknesses = {}
    scripts = directives.get("script-src", directives.get("default-src"))
    if scripts is None:
        weaknesses["csp-no-script"] = ("medium", "CSP does not restrict scripts", 12)
    else:
        guarded = any(source.startswith(("'nonce-", "'sha")) or source == "'strict-dynamic'" for source in scripts)
        if "'unsafe-inline'" in scripts and not guarded:
            weaknesses["csp-unsafe-inline"] = ("medium", "CSP allows inline scripts", 8)
        if "'unsafe-eval'" in scripts:
            weaknesses["csp-unsafe-eval"] = ("medium", "CSP allows eval", 5)
        broad = {"*", "http:", "https:", "data:"}
        if broad.intersection(scripts) and "'strict-dynamic'" not in scripts:
            weaknesses["csp-broad-source"] = ("medium", "CSP allows scripts from almost anywhere", 8)
    if "object-src" not in directives and directives.get("default-src") != ["'none'"]:
        weaknesses["csp-object-src"] = ("low", "CSP does not block plugin content", 3)
    if "base-uri" not in directives:
        weaknesses["csp-base-uri"] = ("low", "CSP does not restrict the base URI", 2)
    return weaknesses


def meta_policies(html: str) -> list[str]:
    soup = BeautifulSoup(html, "html.parser")
    return [
        tag.get("content", "")
        for tag in soup.find_all("meta")
        if tag.get("http-equiv", "").lower() == "content-security-policy"
    ]


def split_policies(values: list[str]) -> list[str]:
    return [policy.strip() for value in values for policy in value.split(",") if policy.strip()]


def check_csp(headers: httpx.Headers, html: str) -> list[Finding]:
    enforced = split_policies(headers.get_list("content-security-policy"))
    enforced += meta_policies(html)
    if not enforced:
        report_only = headers.get("content-security-policy-report-only")
        title = "CSP is only in report mode" if report_only else "No Content-Security-Policy"
        return [
            header_finding(
                "csp-missing",
                "high",
                title,
                "Nothing limits which scripts the page may run, so an injected script would execute freely.",
                report_only or "Content-Security-Policy header is absent",
                "CWE-1021",
                20,
                "csp",
            )
        ]
    parsed = [policy_weaknesses(parse_policy(policy)) for policy in enforced]
    shared = set(parsed[0]).intersection(*parsed[1:])
    return [
        header_finding(
            key,
            severity,
            title,
            "The policy is present but leaves a gap an attacker could use.",
            " | ".join(enforced)[:600],
            "CWE-693",
            penalty,
            "csp",
        )
        for key, (severity, title, penalty) in parsed[0].items()
        if key in shared
    ]


def check_hsts(headers: httpx.Headers) -> list[Finding]:
    value = headers.get("strict-transport-security")
    if not value:
        return [
            header_finding(
                "hsts-missing",
                "high",
                "No Strict-Transport-Security",
                "Browsers may still try plain HTTP first, which lets a network attacker intercept the visit.",
                "Strict-Transport-Security header is absent",
                "CWE-319",
                15,
                "hsts",
            )
        ]
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.IGNORECASE)
    if not match or int(match.group(1)) < rules.HSTS_MINIMUM_AGE:
        return [
            header_finding(
                "hsts-short",
                "medium",
                "HSTS lifetime is too short",
                "A max-age under 180 days gives little lasting protection.",
                value,
                "CWE-319",
                7,
                "hsts",
            )
        ]
    if "includesubdomains" not in value.lower():
        return [
            header_finding(
                "hsts-subdomains",
                "info",
                "HSTS does not cover subdomains",
                "Adding includeSubDomains protects sibling hosts too.",
                value,
                "CWE-319",
                0,
                "hsts",
            )
        ]
    return []


def check_simple_headers(headers: httpx.Headers) -> list[Finding]:
    findings = []
    framing = headers.get("x-frame-options", "").strip().lower()
    policies = split_policies(headers.get_list("content-security-policy"))
    ancestors = any("frame-ancestors" in parse_policy(policy) for policy in policies)
    if framing not in {"deny", "sameorigin"} and not ancestors:
        findings.append(
            header_finding(
                "frame-options",
                "medium",
                "The page can be framed by other sites",
                "Without framing protection, another site can overlay the page and capture clicks.",
                framing or "X-Frame-Options and frame-ancestors are absent",
                "CWE-1021",
                8,
                "frame",
            )
        )
    sniffing = headers.get("x-content-type-options", "")
    if sniffing.split(",")[0].strip().lower() != "nosniff":
        findings.append(
            header_finding(
                "nosniff",
                "low",
                "MIME sniffing is not disabled",
                "Browsers may reinterpret a file as a script.",
                sniffing or "X-Content-Type-Options header is absent",
                "CWE-693",
                6,
                "nosniff",
            )
        )
    referrer = headers.get("referrer-policy", "")
    effective = referrer.split(",")[-1].strip().lower()
    if not effective or effective == "unsafe-url":
        findings.append(
            header_finding(
                "referrer-policy",
                "low",
                "Referrer-Policy is missing or permissive",
                "Full page addresses, including query strings, may be shared with other sites.",
                referrer or "Referrer-Policy header is absent",
                "CWE-200",
                5,
                "referrer",
            )
        )
    if not headers.get("permissions-policy"):
        findings.append(
            header_finding(
                "permissions-policy",
                "low",
                "No Permissions-Policy",
                "Browser features such as camera and location are not explicitly limited.",
                "Permissions-Policy header is absent",
                "CWE-693",
                4,
                "permissions",
            )
        )
    return findings


def check_deprecated(headers: httpx.Headers) -> list[Finding]:
    present = [f"{name}: {reason}" for name, reason in rules.DEPRECATED_HEADERS.items() if name in headers]
    protection = headers.get("x-xss-protection", "").strip()
    if protection and not protection.startswith("0"):
        present.append("x-xss-protection: the legacy filter can introduce its own flaws")
    if not present:
        return []
    return [
        header_finding(
            "deprecated-headers",
            "low",
            "Deprecated security headers",
            "These headers no longer help and some cause harm.",
            "\n".join(present),
            "CWE-477",
            2,
            "deprecated",
        )
    ]


def check_cors(headers: httpx.Headers) -> list[Finding]:
    origin = headers.get("access-control-allow-origin", "").strip()
    credentials = headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    evidence = f"Access-Control-Allow-Origin: {origin}\nAccess-Control-Allow-Credentials: {str(credentials).lower()}"
    if origin == "null" or (origin == "*" and credentials):
        return [
            header_finding(
                "cors-unsafe",
                "high" if origin == "null" else "medium",
                "Unsafe cross-origin policy",
                (
                    "A null origin can be forged by sandboxed pages, "
                    "and a wildcard with credentials signals a broken policy."
                ),
                evidence,
                "CWE-942",
                15,
                "cors",
                "cors",
            )
        ]
    if origin == "*":
        return [
            header_finding(
                "cors-wildcard",
                "info",
                "Any origin may read this response",
                "This is fine for public content and risky for anything personal.",
                evidence,
                "CWE-942",
                2,
                "cors",
                "cors",
            )
        ]
    return []


def check_banners(headers: httpx.Headers) -> list[Finding]:
    leaks = []
    server = headers.get("server", "")
    if re.search(r"\d", server):
        leaks.append(f"Server: {server}")
    for name in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if name in headers:
            leaks.append(f"{name}: {headers[name]}")
    if not leaks:
        return []
    return [
        header_finding(
            "banners",
            "low",
            "Server software is advertised",
            "Version banners help attackers match the site to known flaws.",
            "\n".join(leaks),
            "CWE-200",
            4,
            "banner",
            "disclosure",
        )
    ]


def check_headers(headers: httpx.Headers, html: str, secure: bool) -> list[Finding]:
    findings = check_csp(headers, html)
    if secure:
        findings += check_hsts(headers)
    findings += check_simple_headers(headers)
    findings += check_deprecated(headers)
    findings += check_cors(headers)
    findings += check_banners(headers)
    return findings
