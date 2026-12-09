import re
from urllib.parse import unquote
from urllib.parse import urljoin
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from app import rules
from app.schemas import Finding
from app.targets import official_brand
from app.targets import registrable_domain


def content_finding(
    key: str, severity: str, title: str, detail: str, evidence: str, weight: int, cwe: str, penalty: int = 0
) -> Finding:
    return Finding(
        id=key,
        category="content",
        severity=severity,
        title=title,
        detail=detail,
        evidence=evidence[:600],
        owasp="A04:2021 Insecure Design",
        cwe=cwe,
        scam_weight=weight,
        hardening_penalty=penalty,
    )


def absolute(base: str, link: str) -> str | None:
    try:
        joined = urljoin(base, link.strip())
        host = urlsplit(joined).hostname
    except ValueError:
        return None
    return joined if host or not joined.startswith(("http://", "https://")) else None


def site_of(url: str) -> str:
    return registrable_domain((urlsplit(url).hostname or "").lower())


def check_passwords(soup: BeautifulSoup, url: str) -> list[Finding]:
    if not soup.select('input[type="password" i]') or not url.startswith("http://"):
        return []
    return [
        content_finding(
            "password-over-http",
            "critical",
            "Password field on an unencrypted page",
            "Anything typed here can be read by others on the network.",
            url,
            30,
            "CWE-319",
            20,
        )
    ]


def check_forms(soup: BeautifulSoup, url: str) -> list[Finding]:
    external = []
    takes_password = False
    for form in soup.find_all("form"):
        action = absolute(url, form.get("action") or url)
        if not action or not action.startswith(("http://", "https://")):
            continue
        if site_of(action) != site_of(url):
            external.append(action)
            takes_password = takes_password or bool(form.select('input[type="password" i]'))
    if not external:
        return []
    return [
        content_finding(
            "external-form",
            "critical" if takes_password else "medium",
            "Password form sends data to another site" if takes_password else "Form submits to another site",
            "Whatever you enter leaves the site you are looking at.",
            "\n".join(external[:5]),
            40 if takes_password else 10,
            "CWE-346",
        )
    ]


def is_hidden(frame) -> bool:
    style = re.sub(r"\s+", "", frame.get("style", "").lower())
    if "display:none" in style or "visibility:hidden" in style:
        return True
    if re.search(r"(?<![-\w])(width|height):0(?![.\d])", style):
        return True
    return frame.get("width") in {"0", "0px"} or frame.get("height") in {"0", "0px"}


def check_frames(soup: BeautifulSoup) -> list[Finding]:
    hidden = [frame.get("src", "(no src)") for frame in soup.find_all("iframe") if is_hidden(frame)]
    if not hidden:
        return []
    return [
        content_finding(
            "hidden-iframe",
            "medium",
            "Hidden or zero-size iframe",
            "Invisible frames can load trackers or malicious content, though analytics tools use them too.",
            "\n".join(hidden[:5]),
            15,
            "CWE-1021",
        )
    ]


def check_refresh(soup: BeautifulSoup, url: str) -> list[Finding]:
    for tag in soup.find_all("meta"):
        if tag.get("http-equiv", "").lower() != "refresh":
            continue
        content = tag.get("content", "")
        match = re.search(r"url\s*=\s*['\"]?([^'\"]+)", content, re.IGNORECASE)
        if not match:
            continue
        destination = absolute(url, match.group(1))
        leaves_site = destination is not None and site_of(destination) != site_of(url)
        return [
            content_finding(
                "meta-refresh",
                "medium" if leaves_site else "low",
                "Page redirects itself with meta refresh",
                "This kind of redirect is easy to miss and is not visible in HTTP headers.",
                content,
                20 if leaves_site else 5,
                "CWE-601",
            )
        ]
    return []


def check_scripts(soup: BeautifulSoup) -> list[Finding]:
    source = "\n".join(script.get_text() for script in soup.find_all("script") if "json" not in script.get("type", ""))
    signals = []
    decoders = len(re.findall(r"\b(?:eval|unescape)\s*\(", source))
    if re.search(r"\beval\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(", source):
        signals.append("eval() runs decoded text")
    elif decoders >= 3:
        signals.append(f"{decoders} calls to eval() or unescape()")
    blobs = re.findall(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{2000,}", source)
    if blobs:
        signals.append(f"{len(blobs)} very long base64-like strings")
    if len(re.findall(r"(?:\\x[0-9a-fA-F]{2}|%u?[0-9a-fA-F]{2}){40,}", source)):
        signals.append("long runs of escaped characters")
    if not signals:
        return []
    return [
        content_finding(
            "obfuscated-script",
            "high" if len(signals) > 1 else "medium",
            "Obfuscated script patterns",
            "Heavily disguised code can hide what a page really does. The script was read, never run.",
            "; ".join(signals),
            30 if len(signals) > 1 else 18,
            "CWE-506",
        )
    ]


def visible_text(soup: BeautifulSoup) -> str:
    chunks = [
        text
        for text in soup.find_all(string=True)
        if text.parent.name not in {"script", "style", "template", "noscript"}
        and type(text).__name__ == "NavigableString"
    ]
    return " ".join(" ".join(chunks).split()).lower()


def check_language(soup: BeautifulSoup) -> list[Finding]:
    text = visible_text(soup)
    matches = [phrase for phrase in rules.URGENCY_PHRASES if re.search(rf"\b{re.escape(phrase)}\b", text)]
    if not matches:
        return []
    return [
        content_finding(
            "urgency-language",
            "high" if len(matches) > 1 else "low",
            "Urgent or too-good-to-be-true wording",
            "Pressure and promised rewards are the core of most scams.",
            ", ".join(f'"{phrase}"' for phrase in matches),
            25 if len(matches) > 1 else 8,
            "CWE-451",
        )
    ]


def check_downloads(soup: BeautifulSoup, url: str) -> list[Finding]:
    risky = rules.EXECUTABLE_EXTENSIONS | rules.ARCHIVE_EXTENSIONS
    external = []
    for anchor in soup.find_all("a", href=True):
        link = absolute(url, anchor["href"])
        if not link or not link.startswith(("http://", "https://")):
            continue
        path = unquote(urlsplit(link).path).lower()
        if path.endswith(tuple(risky)) and site_of(link) != site_of(url):
            external.append(link)
    if not external:
        return []
    return [
        content_finding(
            "external-download",
            "medium",
            "Downloads hosted on another site",
            "The file you receive does not come from the site you are reading.",
            "\n".join(dict.fromkeys(external[:5])),
            18,
            "CWE-494",
        )
    ]


def check_impersonation(soup: BeautifulSoup, url: str) -> list[Finding]:
    if not soup.title or not soup.select('input[type="password" i]'):
        return []
    title = soup.title.get_text().strip()
    host = urlsplit(url).hostname or ""
    if official_brand(host):
        return []
    for keyword, brand in rules.BRAND_KEYWORDS.items():
        if re.search(rf"\b{re.escape(keyword)}\b", title.lower()):
            return [
                content_finding(
                    "title-impersonation",
                    "high",
                    f"Sign-in page names {brand} on an unrelated domain",
                    "A password box under a familiar name on the wrong domain is a classic phishing sign.",
                    f"Title: {title}\nHost: {host}",
                    35,
                    "CWE-451",
                )
            ]
    return []


def check_page(html: str, url: str) -> list[Finding]:
    if not html:
        return []
    soup = BeautifulSoup(html, "html.parser")
    return [
        *check_passwords(soup, url),
        *check_forms(soup, url),
        *check_frames(soup),
        *check_refresh(soup, url),
        *check_scripts(soup),
        *check_language(soup),
        *check_downloads(soup, url),
        *check_impersonation(soup, url),
    ]
