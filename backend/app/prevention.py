from app.schemas import Finding

CHECK_ADDRESS = "Type the official address yourself or use a saved bookmark instead of this link."

NO_SECRETS = "Do not enter passwords, card details or one-time codes on this page."

ALREADY_ENTERED = "If you already entered a password, change it on the real site and turn on two-factor sign-in."

SCAN_FILE = "Do not open the file. If you already downloaded it, delete it or scan it with your antivirus first."

OFFICIAL_SOURCE = "Get software only from the publisher's official website or your device's app store."

STEPS = {
    "homoglyph": [CHECK_ADDRESS, NO_SECRETS, ALREADY_ENTERED],
    "domain-embedded": [CHECK_ADDRESS, NO_SECRETS, ALREADY_ENTERED],
    "brand-in-host": [CHECK_ADDRESS, NO_SECRETS, ALREADY_ENTERED],
    "typosquat": [CHECK_ADDRESS, "Check the spelling of the domain letter by letter before signing in."],
    "brand-other-suffix": ["Confirm on the company's main website that it really owns this domain.", CHECK_ADDRESS],
    "title-impersonation": [NO_SECRETS, CHECK_ADDRESS, ALREADY_ENTERED],
    "at-sign": ["Do not open links with an @ before the domain.", CHECK_ADDRESS],
    "punycode": ["Compare the address with the official one, since foreign letters can look identical.", CHECK_ADDRESS],
    "raw-ip": ["Ask the sender for the proper domain name.", NO_SECRETS],
    "risky-tld": ["Treat this domain ending with extra caution and verify who runs the site.", NO_SECRETS],
    "lure-hyphen": [CHECK_ADDRESS, NO_SECRETS],
    "lure-path": ["Open your account from the official app or website to see whether any action is really needed."],
    "crowded-host": ["Read the domain from right to left to find who really owns the address."],
    "shortener": ["Preview or expand the short link before opening it."],
    "odd-port": ["Confirm with the site owner that this port is expected."],
    "young-domain": ["Do not pay or share personal details until you have verified the business elsewhere."],
    "long-redirect": ["Check the final address in the redirect chain before doing anything on the page."],
    "cross-domain-redirect": ["Make sure the final domain is the one you meant to visit."],
    "downgrade": ["Do not enter anything after the redirect.", "Site owners should redirect only to HTTPS addresses."],
    "blocked-redirect": ["Close the link and report it to whoever sent it."],
    "download": [OFFICIAL_SOURCE, "Check the publisher's signature or checksum before running a download."],
    "download-disguised": [SCAN_FILE, OFFICIAL_SOURCE, "Show file extensions in your file manager to spot disguises."],
    "external-download": [OFFICIAL_SOURCE, "Verify the file's checksum against the publisher's website."],
    "password-over-http": [NO_SECRETS, ALREADY_ENTERED, "Site owners must serve every sign-in page over HTTPS."],
    "external-form": [NO_SECRETS, "Site owners should submit forms only to domains they control."],
    "hidden-iframe": ["Keep your browser updated.", "Site owners should remove any frame they did not add."],
    "meta-refresh": [
        "Check the address bar after the page moves.",
        "Site owners should use a server redirect instead.",
    ],
    "obfuscated-script": [
        "Close the page if you did not expect to visit it.",
        "Site owners should compare the scripts with their source and remove unknown code.",
    ],
    "urgency-language": [
        "Slow down. Real organisations rarely demand action within minutes.",
        "Never send money or recovery phrases because a page tells you to.",
    ],
    "no-https": [NO_SECRETS, "Site owners should install a certificate and redirect all HTTP traffic to HTTPS."],
    "certificate-expired": ["Do not continue past browser warnings.", "Renew the certificate and automate renewal."],
    "certificate-untrusted": [
        "Do not continue past browser warnings.",
        "Install a certificate from a trusted authority with the full chain and the correct hostname.",
    ],
    "certificate-expiring": ["Renew the certificate now and automate renewal."],
    "legacy-tls": ["Disable TLS 1.1 and older, and allow only TLS 1.2 and 1.3."],
    "weak-cipher": ["Remove weak cipher suites from the server configuration."],
    "csp-missing": [
        "Add a Content-Security-Policy, first in report-only mode, then enforce it.",
        "Escape all user input before showing it on a page.",
    ],
    "csp-no-script": ["Add a script-src directive that lists only the sources you use."],
    "csp-unsafe-inline": ["Move inline scripts into files, or allow them with a nonce or hash."],
    "csp-unsafe-eval": ["Replace eval and similar calls, then remove 'unsafe-eval'."],
    "csp-broad-source": ["Replace wildcard script sources with specific trusted hosts or nonces."],
    "csp-object-src": ["Add object-src 'none' to the policy."],
    "csp-base-uri": ["Add base-uri 'self' to the policy."],
    "hsts-missing": ["Send Strict-Transport-Security on every HTTPS response."],
    "hsts-short": ["Raise max-age to at least 31536000 once HTTPS works everywhere."],
    "hsts-subdomains": ["Add includeSubDomains after checking that every subdomain supports HTTPS."],
    "frame-options": ["Block framing with X-Frame-Options or the frame-ancestors directive."],
    "nosniff": ["Send X-Content-Type-Options: nosniff and set a correct Content-Type on every file."],
    "referrer-policy": ["Set a strict Referrer-Policy and keep secrets out of URLs."],
    "permissions-policy": ["Turn off browser features the site does not need."],
    "deprecated-headers": ["Remove outdated headers from the server or proxy configuration."],
    "cors-unsafe": ["Allow only a fixed list of trusted origins and never the null origin."],
    "cors-wildcard": ["Keep the wildcard only for public data."],
    "banners": ["Hide version details and keep the server software patched."],
    "cookie-secure": ["Mark cookies Secure so they travel only over HTTPS."],
    "cookie-httponly": ["Mark session cookies HttpOnly so page scripts cannot read them."],
    "cookie-httponly-other": ["Add HttpOnly to cookies that scripts do not need."],
    "cookie-samesite": ["Set SameSite to Lax or Strict."],
    "cookie-samesite-none": ["Add Secure to every SameSite=None cookie."],
    "cookie-prefix": ["Follow the prefix rules: Secure, and for __Host- also Path=/ with no Domain."],
}

GENERAL_ADVICE = [
    "Check that the address is the one you expected before signing in.",
    "Keep your browser and operating system updated.",
]


def attach_steps(findings: list[Finding]) -> None:
    for finding in findings:
        finding.prevention = STEPS.get(finding.id, [])


def top_steps(findings: list[Finding]) -> list[str]:
    steps = [
        step
        for finding in findings
        if finding.scam_weight > 0
        for step in finding.prevention
        if not step.startswith(("Site owners", "Install", "Renew"))
    ]
    return list(dict.fromkeys(steps))[:6] or GENERAL_ADVICE
