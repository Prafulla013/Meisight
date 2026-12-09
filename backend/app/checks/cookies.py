from app import rules
from app.schemas import Finding
from app.snippets import FIXES

PROBLEMS = {
    "secure": ("medium", "Cookies sent without Secure", "CWE-614", 5),
    "httponly": ("medium", "Session cookies readable by scripts", "CWE-1004", 5),
    "httponly-other": ("info", "Cookies readable by scripts", "CWE-1004", 1),
    "samesite": ("low", "Cookies without an explicit SameSite", "CWE-1275", 3),
    "samesite-none": ("medium", "SameSite=None without Secure", "CWE-1275", 4),
    "prefix": ("medium", "Cookie prefix rules are broken", "CWE-614", 4),
}


def parse_cookie(header: str) -> tuple[str, dict[str, str]]:
    pair, *rest = header.split(";")
    name = pair.split("=", 1)[0].strip()
    attributes = {}
    for item in rest:
        key, _, value = item.partition("=")
        attributes[key.strip().lower()] = value.strip()
    return name, attributes


def cookie_problems(name: str, attributes: dict[str, str], secure_page: bool) -> list[str]:
    problems = []
    secure = "secure" in attributes
    if secure_page and not secure:
        problems.append("secure")
    if "httponly" not in attributes:
        sensitive = any(hint in name.lower() for hint in rules.SESSION_COOKIE_HINTS)
        problems.append("httponly" if sensitive else "httponly-other")
    same_site = attributes.get("samesite", "").lower()
    if not same_site:
        problems.append("samesite")
    elif same_site == "none" and not secure:
        problems.append("samesite-none")
    if name.startswith("__Secure-") and not secure:
        problems.append("prefix")
    if name.startswith("__Host-"):
        if not secure or "domain" in attributes or attributes.get("path") != "/":
            problems.append("prefix")
    return problems


def check_cookies(cookies: list[tuple[str, str]]) -> list[Finding]:
    affected: dict[str, list[str]] = {}
    for url, header in cookies:
        name, attributes = parse_cookie(header)
        for problem in cookie_problems(name, attributes, url.startswith("https://")):
            names = affected.setdefault(problem, [])
            if name not in names:
                names.append(name)
    return [
        Finding(
            id=f"cookie-{problem}",
            category="cookies",
            severity=severity,
            title=title,
            detail="Missing cookie attributes make theft or cross-site misuse easier. Values are never recorded.",
            evidence=", ".join(affected[problem])[:400],
            owasp="A05:2021 Security Misconfiguration",
            cwe=cwe,
            hardening_penalty=penalty,
            fixes=FIXES["cookies"],
        )
        for problem, (severity, title, cwe, penalty) in PROBLEMS.items()
        if problem in affected
    ]
