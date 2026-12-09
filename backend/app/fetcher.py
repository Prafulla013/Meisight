import asyncio
import ssl
import time
import zlib
from dataclasses import dataclass
from dataclasses import field
from urllib.parse import urljoin
from urllib.parse import urlsplit

import httpx

from app.schemas import Hop
from app.targets import BlockedTarget
from app.targets import Target
from app.targets import UnresolvedTarget
from app.targets import resolve_target

MAX_REDIRECTS = 8

MAX_BODY_BYTES = 1_500_000

BODY_DEADLINE = 8.0

FETCH_DEADLINE = 22.0

HOP_TIMEOUT = httpx.Timeout(6.0, connect=5.0)

REDIRECT_STATUSES = {301, 302, 303, 307, 308}

REQUEST_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; Meisight/1.0; security audit)",
    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
    "Accept-Encoding": "identity",
}


@dataclass
class Page:
    url: str
    status: int
    headers: httpx.Headers
    html: str = ""


@dataclass
class Journey:
    hops: list[Hop] = field(default_factory=list)
    cookies: list[tuple[str, str]] = field(default_factory=list)
    page: Page | None = None
    blocked: str | None = None
    failure: str | None = None

    @property
    def final_url(self) -> str:
        return self.hops[-1].url


def lenient_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    return context


def redact_credentials(url: str) -> str:
    parts = urlsplit(url)
    if not parts.password:
        return url
    userinfo, host = parts.netloc.rsplit("@", 1)
    username = userinfo.split(":", 1)[0]
    return parts._replace(netloc=f"{username}:***@{host}").geturl()


async def read_html(response: httpx.Response) -> str:
    content_type = response.headers.get("content-type", "").lower()
    disposition = response.headers.get("content-disposition", "").lower()
    if "html" not in content_type or disposition.startswith("attachment"):
        return ""
    encoding = response.headers.get("content-encoding", "").lower()
    inflater = None
    if encoding in {"gzip", "deflate"}:
        inflater = zlib.decompressobj(zlib.MAX_WBITS | 32)
    elif encoding not in {"", "identity"}:
        return ""
    body = bytearray()
    deadline = time.monotonic() + BODY_DEADLINE
    try:
        async for chunk in response.aiter_raw():
            if inflater:
                chunk = inflater.decompress(chunk, MAX_BODY_BYTES - len(body))
            body.extend(chunk)
            if len(body) >= MAX_BODY_BYTES or time.monotonic() > deadline:
                break
    except (httpx.HTTPError, zlib.error):
        pass
    charset = response.charset_encoding or "utf-8"
    try:
        return bytes(body[:MAX_BODY_BYTES]).decode(charset, errors="replace")
    except LookupError:
        return bytes(body[:MAX_BODY_BYTES]).decode("utf-8", errors="replace")


async def request_hop(target: Target) -> Page:
    request = httpx.Request(
        "GET",
        target.pinned_url,
        headers={**REQUEST_HEADERS, "Host": target.host_header},
        extensions={"sni_hostname": target.host, "timeout": HOP_TIMEOUT.as_dict()},
    )
    async with httpx.AsyncHTTPTransport(verify=lenient_context(), trust_env=False) as transport:
        response = await transport.handle_async_request(request)
        try:
            html = ""
            if response.status_code not in REDIRECT_STATUSES:
                html = await read_html(response)
            return Page(redact_credentials(target.url), response.status_code, response.headers, html)
        finally:
            await response.aclose()


async def walk(journey: Journey, start_url: str, allow_local: bool) -> None:
    url = start_url
    visited = set()
    for _ in range(MAX_REDIRECTS + 1):
        hop = Hop(url=redact_credentials(url))
        journey.hops.append(hop)
        visited.add(url)
        started = time.monotonic()
        try:
            target = await resolve_target(url, allow_local)
            hop.address = target.address
            page = await request_hop(target)
        except BlockedTarget as error:
            hop.note = f"Blocked: {error}"
            journey.blocked = str(error)
            return
        except UnresolvedTarget as error:
            hop.note = str(error)
            journey.failure = str(error)
            return
        except (httpx.HTTPError, httpx.InvalidURL, ssl.SSLError, OSError, UnicodeError) as error:
            reason = str(error) or type(error).__name__
            hop.note = f"Request failed: {reason}"
            journey.failure = reason
            return
        hop.status = page.status
        hop.elapsed_ms = round((time.monotonic() - started) * 1000)
        journey.cookies.extend((hop.url, cookie) for cookie in page.headers.get_list("set-cookie"))
        location = page.headers.get("location")
        if page.status not in REDIRECT_STATUSES or not location:
            journey.page = page
            return
        try:
            url = urljoin(url, location)
        except ValueError:
            hop.note = "The redirect target is malformed"
            journey.failure = hop.note
            return
        hop.location = redact_credentials(url)
        if url in visited:
            hop.note = "Redirect loop detected"
            journey.failure = hop.note
            return
    journey.hops[-1].note = f"Stopped after {MAX_REDIRECTS} redirects"
    journey.failure = journey.hops[-1].note


async def follow(url: str, allow_local: bool) -> Journey:
    journey = Journey()
    try:
        await asyncio.wait_for(walk(journey, url, allow_local), FETCH_DEADLINE)
    except TimeoutError:
        journey.failure = "The site took too long to respond"
        journey.hops[-1].note = journey.failure
    return journey
