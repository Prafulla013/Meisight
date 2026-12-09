from app.schemas import Certificate
from app.schemas import DomainProfile
from app.schemas import Finding
from app.snippets import FIXES

CRYPTOGRAPHY = "A02:2021 Cryptographic Failures"


def transport_finding(
    key: str, severity: str, title: str, detail: str, evidence: str, cwe: str, penalty: int, weight: int, fix: str
) -> Finding:
    return Finding(
        id=key,
        category="transport",
        severity=severity,
        title=title,
        detail=detail,
        evidence=evidence,
        owasp=CRYPTOGRAPHY,
        cwe=cwe,
        hardening_penalty=penalty,
        scam_weight=weight,
        fixes=FIXES[fix],
    )


def check_plain_http(url: str) -> list[Finding]:
    if not url.startswith("http://"):
        return []
    return [
        transport_finding(
            "no-https",
            "high",
            "The page is served without HTTPS",
            "Traffic can be read or altered on the way.",
            url,
            "CWE-319",
            40,
            10,
            "https",
        )
    ]


def check_certificate(certificate: Certificate) -> list[Finding]:
    findings = []
    expires = certificate.days_remaining
    if expires is not None and expires < 0:
        findings.append(
            transport_finding(
                "certificate-expired",
                "critical",
                "The certificate has expired",
                "Browsers will warn visitors away.",
                f"Expired on {certificate.expires_on}",
                "CWE-298",
                35,
                25,
                "tls",
            )
        )
    elif not certificate.trusted:
        findings.append(
            transport_finding(
                "certificate-untrusted",
                "critical",
                "The certificate could not be verified",
                "The site's identity cannot be confirmed.",
                certificate.error or "Verification failed",
                "CWE-295",
                35,
                25,
                "tls",
            )
        )
    elif expires is not None and expires < 14:
        findings.append(
            transport_finding(
                "certificate-expiring",
                "medium",
                "The certificate expires soon",
                "Renew it before visitors start seeing errors.",
                f"{expires} days left, until {certificate.expires_on}",
                "CWE-298",
                5,
                0,
                "tls",
            )
        )
    if certificate.protocol in {"SSLv3", "TLSv1", "TLSv1.1"}:
        findings.append(
            transport_finding(
                "legacy-tls",
                "high",
                f"Outdated protocol {certificate.protocol}",
                "These TLS versions are formally deprecated.",
                f"{certificate.protocol} with {certificate.cipher}",
                "CWE-327",
                20,
                0,
                "tls",
            )
        )
    weak = ("RC4", "3DES", "DES-CBC", "NULL", "MD5", "EXPORT")
    if certificate.cipher and any(marker in certificate.cipher for marker in weak):
        findings.append(
            transport_finding(
                "weak-cipher",
                "high",
                "Weak cipher suite negotiated",
                "This cipher has known weaknesses.",
                certificate.cipher,
                "CWE-327",
                15,
                0,
                "tls",
            )
        )
    return findings


def check_domain_age(profile: DomainProfile) -> list[Finding]:
    age = profile.age_days
    if age is None or age >= 180:
        return []
    fresh = age < 30
    return [
        Finding(
            id="young-domain",
            category="domain",
            severity="high" if fresh else "medium",
            title=f"Domain was registered {age} days ago",
            detail="Most scam sites live on very new domains, although honest new projects do too.",
            evidence=f"{profile.registrable} registered on {profile.registered_on}",
            owasp="A04:2021 Insecure Design",
            cwe="CWE-451",
            scam_weight=35 if fresh else 15,
        )
    ]
