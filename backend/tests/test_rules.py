import asyncio

import pytest

from app.checks.address import check_url
from app.checks.cookies import check_cookies
from app.checks.page import check_page
from app.prevention import attach_steps
from app.prevention import top_steps
from app.targets import BlockedTarget
from app.targets import is_public
from app.targets import resolve_target


def ids(findings):
    return {finding.id for finding in findings}


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/python/cpython",
        "https://www.python.org/downloads/",
        "https://en.wikipedia.org/wiki/Phishing",
        "https://stackoverflow.com/questions",
        "https://www.bbc.co.uk/news",
        "https://black.readthedocs.io/en/stable/",
        "https://freecodecamp.org/learn",
        "https://get-me-there.org/",
    ],
)
def test_ordinary_addresses_stay_quiet(url):
    assert check_url(url) == []


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://paypa1.example/", "homoglyph"),
        ("http://xn--pple-43d.example/", "homoglyph"),
        ("http://paypal.com.account.example/", "domain-embedded"),
        ("http://paypal-help.example/", "brand-in-host"),
        ("http://gogle.example/", "typosquat"),
        ("http://github.com@evil.example/", "at-sign"),
        ("http://203.0.113.9/", "raw-ip"),
        ("http://files.example/report.pdf.exe", "download-disguised"),
        ("http://files.example/get?file=setup.msi", "download"),
    ],
)
def test_suspicious_addresses_are_flagged(url, expected):
    assert expected in ids(check_url(url))


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.8",
        "192.168.1.1",
        "169.254.1.1",
        "100.64.0.1",
        "224.0.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
    ],
)
def test_internal_addresses_are_not_public(address):
    assert not is_public(address)


def test_public_address_is_public():
    assert is_public("93.184.216.34")


def test_metadata_stays_blocked_with_local_targets_allowed():
    with pytest.raises(BlockedTarget):
        asyncio.run(resolve_target("http://169.254.169.254/", allow_local=True))


def test_cookie_values_never_reach_evidence():
    findings = check_cookies([("https://site.example/", "sessionid=topsecret; Path=/")])
    assert "cookie-secure" in ids(findings)
    assert all("topsecret" not in finding.evidence for finding in findings)


def test_external_password_form_is_critical():
    html = '<form action="https://collector.example/"><input type="password"></form>'
    findings = check_page(html, "https://shop.example/")
    assert findings[0].id == "external-form"
    assert findings[0].severity == "critical"


def test_every_flag_comes_with_prevention():
    html = '<form action="https://collector.example/"><input type="password"></form><p>Act now</p>'
    findings = check_url("http://github.com@paypa1-login.top:8080/setup.exe") + check_page(html, "http://shop.example/")
    attach_steps(findings)
    assert findings
    assert all(finding.prevention for finding in findings)
    assert top_steps(findings)
