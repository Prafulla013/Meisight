import re
import unicodedata
from difflib import SequenceMatcher
from pathlib import PurePosixPath
from urllib.parse import parse_qsl
from urllib.parse import unquote
from urllib.parse import urlsplit

from app import rules
from app.schemas import Finding
from app.targets import literal_address
from app.targets import official_brand
from app.targets import registrable_domain

DECEPTION = "A07:2021 Identification and Authentication Failures"

INTEGRITY = "A08:2021 Software and Data Integrity Failures"


def address_finding(
    key: str, severity: str, title: str, detail: str, evidence: str, weight: int, cwe: str = "CWE-451"
) -> Finding:
    return Finding(
        id=key,
        category="address",
        severity=severity,
        title=title,
        detail=detail,
        evidence=evidence,
        owasp=DECEPTION,
        cwe=cwe,
        scam_weight=weight,
    )


def unicode_label(label: str) -> str:
    if not label.startswith("xn--"):
        return label
    try:
        return label[4:].encode("ascii").decode("punycode")
    except UnicodeError:
        return label


def skeleton(text: str) -> str:
    plain = unicodedata.normalize("NFKD", text.translate(rules.CONFUSABLE_CHARACTERS))
    stripped = "".join(character for character in plain if not unicodedata.combining(character))
    return stripped.replace("rn", "m").replace("vv", "w")


def edit_distance(first: str, second: str) -> int:
    rows = [list(range(len(second) + 1))]
    for i in range(1, len(first) + 1):
        row = [i]
        for j in range(1, len(second) + 1):
            cost = 0 if first[i - 1] == second[j - 1] else 1
            best = min(rows[i - 1][j] + 1, row[j - 1] + 1, rows[i - 1][j - 1] + cost)
            swapped = i > 1 and j > 1 and first[i - 1] == second[j - 2] and first[i - 2] == second[j - 1]
            if swapped:
                best = min(best, rows[i - 2][j - 2] + 1)
            row.append(best)
        rows.append(row)
    return rows[-1][-1]


def is_near(name: str, keyword: str) -> bool:
    if len(keyword) < 5 or abs(len(name) - len(keyword)) > 2:
        return False
    distance = edit_distance(name, keyword)
    if distance == 1:
        rearranged = len(name) != len(keyword) or sorted(name) == sorted(keyword)
        return len(keyword) > 5 or rearranged
    return len(keyword) >= 8 and distance == 2 and SequenceMatcher(None, name, keyword).ratio() >= 0.8


def check_lookalike(host: str) -> list[Finding]:
    registrable = registrable_domain(host)
    name = unicode_label(registrable.split(".")[0])
    labels = [unicode_label(label) for label in host.split(".")]
    words = [word for label in labels for word in label.split("-") if word]

    for brand, domains in rules.BRANDS.items():
        for domain in domains:
            dashed = re.escape(domain.replace(".", "-"))
            if f".{domain}." in f".{host}" or re.search(rf"(^|[.-]){dashed}-", host):
                return [
                    address_finding(
                        "domain-embedded",
                        "critical",
                        f"Pretends to be {domain}",
                        f"The real {brand} domain appears inside a different domain that someone else controls.",
                        f"{host} actually belongs to {registrable}",
                        60,
                    )
                ]

    for keyword, brand in rules.BRAND_KEYWORDS.items():
        disguised = [word for word in [name, *words] if word != keyword and skeleton(word) == keyword]
        if disguised:
            return [
                address_finding(
                    "homoglyph",
                    "critical",
                    f"Imitates {brand} with lookalike characters",
                    "Characters have been swapped for others that look almost identical.",
                    f"'{disguised[0]}' reads like '{keyword}' in {host}",
                    55,
                )
            ]

    for keyword, brand in rules.BRAND_KEYWORDS.items():
        if name == keyword:
            return [
                address_finding(
                    "brand-other-suffix",
                    "medium",
                    f"Uses the {brand} name on an unlisted domain",
                    "Large companies own several domains, but this one is not on the official list.",
                    registrable,
                    25,
                )
            ]
        if keyword in words:
            owned = keyword in name.split("-")
            return [
                address_finding(
                    "brand-in-host",
                    "high" if owned else "medium",
                    f"Mentions {brand} on a domain it does not own",
                    "Scam sites place brand names in subdomains or hyphenated names to look familiar.",
                    host,
                    40 if owned else 25,
                )
            ]

    for keyword, brand in rules.BRAND_KEYWORDS.items():
        if is_near(name, keyword):
            return [
                address_finding(
                    "typosquat",
                    "high",
                    f"Spelled almost like {brand}",
                    "A one or two letter difference is a common way to catch mistyped addresses.",
                    f"'{name}' compared with '{keyword}'",
                    45,
                )
            ]
    return []


def check_host(host: str) -> list[Finding]:
    if literal_address(host):
        return [
            address_finding(
                "raw-ip",
                "high",
                "Raw IP address instead of a domain",
                "Legitimate public services are rarely shared as bare numbers.",
                host,
                30,
            )
        ]
    findings = [] if official_brand(host) else check_lookalike(host)
    if official_brand(host):
        return findings
    labels = host.split(".")
    if any(label.startswith("xn--") for label in labels):
        readable = ".".join(unicode_label(label) for label in labels)
        findings.append(
            address_finding(
                "punycode",
                "high",
                "Internationalized (punycode) hostname",
                "Non-Latin characters can imitate familiar letters.",
                f"{host} displays as {readable}",
                25,
                "CWE-1007",
            )
        )
    if labels[-1] in rules.RISKY_TLDS:
        findings.append(
            address_finding(
                "risky-tld",
                "medium",
                f"The .{labels[-1]} ending is often abused",
                "Cheap or free domain endings are popular for throwaway scam sites.",
                host,
                15,
            )
        )
    hyphenated = unicode_label(registrable_domain(host).split(".")[0])
    lures = sorted(word for word in rules.LURE_WORDS if word in host)
    if "-" in host and lures:
        findings.append(
            address_finding(
                "lure-hyphen",
                "high" if len(lures) > 1 else "medium",
                "Hyphenated name built from lure words",
                "Names like secure-login-update are typical of phishing pages.",
                f"{host} contains: {', '.join(lures)}",
                25 if len(lures) > 1 else 15,
            )
        )
    if hyphenated.count("-") >= 3 or len(labels) >= 5:
        findings.append(
            address_finding(
                "crowded-host",
                "low",
                "Unusually crowded hostname",
                "Many hyphens or subdomains can hide the real owner on small screens.",
                host,
                10,
            )
        )
    if registrable_domain(host) in rules.URL_SHORTENERS:
        findings.append(
            address_finding(
                "shortener",
                "medium",
                "Shortened link",
                "The true destination is hidden until the link is opened.",
                host,
                15,
            )
        )
    return findings


def risky_names(url: str) -> list[str]:
    parts = urlsplit(url)
    candidates = [unquote(parts.path)]
    candidates += [value for _, value in parse_qsl(parts.query)]
    return [candidate.rstrip("/").rsplit("/", 1)[-1] for candidate in candidates if candidate]


def disposition_name(disposition: str) -> str | None:
    extended = re.search(r"filename\*\s*=\s*[^']*'[^']*'([^;]+)", disposition, re.IGNORECASE)
    if extended:
        return unquote(extended.group(1)).strip()
    plain = re.search(r"filename\s*=\s*\"?([^\";]+)", disposition, re.IGNORECASE)
    if plain:
        return plain.group(1).strip()
    return None


def download_finding(filename: str, source: str, trusted: bool) -> Finding | None:
    suffixes = [suffix.lower() for suffix in PurePosixPath(filename.strip(". ")).suffixes]
    if not suffixes:
        return None
    extension = suffixes[-1]
    executable = extension in rules.EXECUTABLE_EXTENSIONS
    if not executable and extension not in rules.ARCHIVE_EXTENSIONS:
        return None
    disguised = executable and len(suffixes) > 1 and suffixes[-2] in rules.DECOY_EXTENSIONS
    weight = 25 if executable else 12
    severity = "high" if executable else "medium"
    title = f"Link delivers a {extension} {'program' if executable else 'archive'}"
    if disguised:
        weight = 45
        severity = "critical"
        title = f"Program disguised with a double extension ({''.join(suffixes[-2:])})"
    if trusted:
        weight = 0
        severity = "info"
    return Finding(
        id=f"download{'-disguised' if disguised else ''}",
        category="download",
        severity=severity,
        title=title,
        detail=(
            "Only open downloaded files when you expected them and trust the publisher. "
            "Meisight did not save or run it."
        ),
        evidence=f"{source}: {filename[:200]}",
        owasp=INTEGRITY,
        cwe="CWE-494",
        scam_weight=weight,
    )


def unusual_port(netloc: str) -> str | None:
    match = re.search(r":(\d+)$", netloc)
    if not match or int(match.group(1)) in {80, 443}:
        return None
    return match.group(1)


def check_url(url: str) -> list[Finding]:
    parts = urlsplit(url)
    host = (parts.hostname or "").rstrip(".").lower()
    trusted = official_brand(host) is not None
    findings = check_host(host)
    if "@" in parts.netloc:
        findings.append(
            address_finding(
                "at-sign",
                "critical",
                "Address uses the @ trick",
                "Everything before @ is ignored, so the link only appears to go there.",
                f"The real destination is {host}",
                40,
            )
        )
    port = unusual_port(parts.netloc)
    if port:
        findings.append(
            address_finding(
                "odd-port",
                "low",
                "Unusual port number",
                "Public websites normally use the standard ports.",
                f"Port {port}",
                8,
            )
        )
    path_lures = sorted(word for word in rules.LURE_WORDS if word in parts.path.lower())
    if not trusted and len(path_lures) >= 2:
        findings.append(
            address_finding(
                "lure-path",
                "low",
                "Pressure words in the page path",
                "The path is worded to look like an account or reward step.",
                ", ".join(path_lures),
                8,
            )
        )
    for filename in risky_names(url):
        finding = download_finding(filename, "URL", trusted)
        if finding:
            findings.append(finding)
            break
    return findings


def check_disposition(url: str, disposition: str) -> list[Finding]:
    filename = disposition_name(disposition)
    if not filename:
        return []
    host = urlsplit(url).hostname or ""
    finding = download_finding(filename, "Content-Disposition", official_brand(host) is not None)
    return [finding] if finding else []


def check_redirects(urls: list[str]) -> list[Finding]:
    findings = []
    trail = "\n".join(urls)
    if len(urls) > 3:
        findings.append(
            address_finding(
                "long-redirect",
                "medium",
                f"{len(urls) - 1} redirects before arriving",
                "Long chains are used to hide the final destination from filters.",
                trail,
                12,
                "CWE-601",
            )
        )
    domains = [registrable_domain((urlsplit(url).hostname or "").lower()) for url in urls]
    if len(set(domains)) > 1:
        weight = 0 if official_brand(domains[-1]) else 10
        findings.append(
            address_finding(
                "cross-domain-redirect",
                "low",
                "Redirects to a different domain",
                "Check that the final domain is the one you expected.",
                " → ".join(dict.fromkeys(domains)),
                weight,
                "CWE-601",
            )
        )
    downgraded = any(
        earlier.lower().startswith("https://") and later.lower().startswith("http://")
        for earlier, later in zip(urls, urls[1:], strict=False)
    )
    if downgraded:
        findings.append(
            address_finding(
                "downgrade",
                "high",
                "Redirect drops from HTTPS to HTTP",
                "The connection loses its encryption partway through.",
                trail,
                20,
                "CWE-319",
            )
        )
    return findings
