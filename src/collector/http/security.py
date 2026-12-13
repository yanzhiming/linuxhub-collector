"""URL allow-listing and SSRF protection.

Every outbound request (including each redirect hop) passes through
``UrlGuard.validate``.  Redirects are never followed automatically by httpx so
a whitelisted host cannot bounce the collector into an internal address.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable, Iterable
from urllib.parse import urlsplit

from collector.errors import BlockedURL
from collector.util.urls import redact_url

Resolver = Callable[[str], Awaitable[list[str]]]

_BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "metadata", "metadata.google.internal"}
_BLOCKED_SUFFIXES = (".localhost", ".local", ".localdomain", ".internal", ".home.arpa", ".lan", ".intranet")
_ALLOWED_SCHEMES = {"http", "https"}


def _is_public_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


class DomainAllowlist:
    """Exact-host allowlist with explicit ``*.suffix`` wildcard entries."""

    def __init__(self, entries: Iterable[str]) -> None:
        self._exact: set[str] = set()
        self._wildcards: set[str] = set()
        for raw in entries:
            entry = raw.strip().lower().rstrip(".")
            if not entry:
                continue
            if entry.startswith("*."):
                self._wildcards.add(entry[2:])
            else:
                self._exact.add(entry)
        self._entries = frozenset(entries)

    @property
    def entries(self) -> frozenset[str]:
        return self._entries

    def allows(self, host: str | None) -> bool:
        if not host:
            return False
        normalized = host.strip().lower().rstrip(".")
        try:
            normalized = normalized.encode("idna").decode("ascii")
        except UnicodeError:
            return False
        if normalized in self._exact:
            return True
        return any(normalized == suffix or normalized.endswith(f".{suffix}") for suffix in self._wildcards)

    def merged(self, extra: Iterable[str]) -> DomainAllowlist:
        return DomainAllowlist([*self._entries, *extra])

    def __contains__(self, host: object) -> bool:
        return isinstance(host, str) and self.allows(host)

    def __len__(self) -> int:
        return len(self._exact) + len(self._wildcards)


async def default_resolver(host: str) -> list[str]:
    try:
        infos = await asyncio.to_thread(socket.getaddrinfo, host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise BlockedURL(f"cannot resolve host {host!r}: {exc}") from exc
    addresses = {info[4][0] for info in infos}
    return sorted(addresses)


class UrlGuard:
    def __init__(
        self,
        allowlist: DomainAllowlist,
        *,
        allow_http: bool = False,
        allow_private_networks: bool = False,
        resolver: Resolver | None = None,
    ) -> None:
        self._allowlist = allowlist
        self._allow_http = allow_http
        self._allow_private = allow_private_networks
        self._resolver = resolver or default_resolver

    @property
    def allowlist(self) -> DomainAllowlist:
        return self._allowlist

    def with_extra_domains(self, domains: Iterable[str]) -> UrlGuard:
        return UrlGuard(
            self._allowlist.merged(domains),
            allow_http=self._allow_http,
            allow_private_networks=self._allow_private,
            resolver=self._resolver,
        )

    async def validate(self, url: str) -> None:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise BlockedURL(f"unsupported URL scheme {scheme!r} for {redact_url(url)}")
        if scheme == "http" and not self._allow_http:
            raise BlockedURL(f"plain HTTP is not allowed: {redact_url(url)}")
        if parts.username or parts.password:
            raise BlockedURL(f"URL must not embed credentials: {redact_url(url)}")
        host = parts.hostname
        if not host:
            raise BlockedURL(f"URL has no host: {redact_url(url)}")

        normalized_host = host.strip().lower().rstrip(".")
        if normalized_host in _BLOCKED_HOSTNAMES or normalized_host.endswith(_BLOCKED_SUFFIXES):
            raise BlockedURL(f"host {normalized_host!r} is not routable for the collector")

        try:
            address_literal = ipaddress.ip_address(normalized_host)
        except ValueError:
            address_literal = None

        # Port restrictions only apply outside local development/test mode.
        if not (self._allow_http and self._allow_private):
            allowed_ports = {443} if scheme == "https" else {80}
            if parts.port is not None and parts.port not in allowed_ports:
                raise BlockedURL(f"port {parts.port} is not allowed for {redact_url(url)}")

        if address_literal is not None:
            if not self._allow_private and not _is_public_ip(str(address_literal)):
                raise BlockedURL(f"IP address {address_literal} is not public")
            return

        if not self._allowlist.allows(normalized_host):
            raise BlockedURL(f"host {normalized_host!r} is not in the domain allowlist")

        if self._allow_private:
            return

        addresses = await self._resolver(normalized_host)
        if not addresses:
            raise BlockedURL(f"host {normalized_host!r} did not resolve")
        blocked = [address for address in addresses if not _is_public_ip(address)]
        if blocked:
            raise BlockedURL(
                f"host {normalized_host!r} resolves to non-public addresses: {', '.join(blocked)}"
            )
