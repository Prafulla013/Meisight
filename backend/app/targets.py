import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from app import rules

RESOLVE_TIMEOUT = 4.0

METADATA_ADDRESSES = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("fd00:ec2::254"),
}

NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")


class BlockedTarget(Exception):
    pass


class UnresolvedTarget(Exception):
    pass


@dataclass
class Target:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    address: str

    @property
    def default_port(self) -> bool:
        return self.port == (443 if self.scheme == "https" else 80)

    @property
    def host_header(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        if self.default_port:
            return host
        return f"{host}:{self.port}"

    @property
    def pinned_url(self) -> str:
        address = f"[{self.address}]" if ":" in self.address else self.address
        return f"{self.scheme}://{address}:{self.port}{self.path}"


def ascii_host(hostname: str) -> str:
    host = hostname.rstrip(".").lower()
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise UnresolvedTarget("The hostname could not be encoded") from error


def literal_address(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        return ipaddress.ip_address(socket.inet_aton(host))
    except (OSError, UnicodeError):
        return None


def registrable_domain(host: str) -> str:
    if literal_address(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    suffix = ".".join(labels[-2:])
    if suffix in rules.MULTI_PART_SUFFIXES or suffix in rules.SHARED_HOSTING_SUFFIXES:
        return ".".join(labels[-3:])
    return suffix


def official_brand(host: str) -> str | None:
    for brand, domains in rules.BRANDS.items():
        for domain in domains:
            if host == domain or host.endswith(f".{domain}"):
                return brand
    return None


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6:
        embedded = ip.ipv4_mapped or ip.sixtofour
        if ip in NAT64_PREFIX:
            embedded = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
        if embedded:
            return is_public(str(embedded))
    if ip.is_loopback or ip.is_link_local or ip.is_private:
        return False
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False
    return ip.is_global


async def resolve_addresses(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        records = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),
            RESOLVE_TIMEOUT,
        )
    except (OSError, UnicodeError, TimeoutError) as error:
        raise UnresolvedTarget(f"{host} did not resolve to an address") from error
    return list(dict.fromkeys(record[4][0] for record in records))


async def resolve_target(url: str, allow_local: bool) -> Target:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as error:
        raise BlockedTarget("The URL is malformed") from error
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise BlockedTarget(f"The scheme '{scheme}' is not allowed")
    if not parts.hostname:
        raise BlockedTarget("The URL has no hostname")
    host = ascii_host(parts.hostname)
    port = port or (443 if scheme == "https" else 80)
    addresses = await resolve_addresses(host, port)
    for address in addresses:
        if ipaddress.ip_address(address.split("%")[0]) in METADATA_ADDRESSES:
            raise BlockedTarget("Cloud metadata endpoints are never audited")
        if not allow_local and not is_public(address):
            raise BlockedTarget(f"{host} resolves to the non-public address {address}")
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return Target(url, scheme, host, port, path, addresses[0])
