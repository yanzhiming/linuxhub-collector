"""Async HTTP client with retries, streaming downloads and SSRF guards."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import random
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urljoin

import httpx

from collector.errors import (
    BlockedURL,
    DownloadError,
    DownloadTooLarge,
    HttpStatusError,
    NetworkError,
)
from collector.http.security import UrlGuard
from collector.models import DownloadedFile
from collector.settings import HttpSettings
from collector.util.urls import redact_url

LOGGER = logging.getLogger(__name__)
T = TypeVar("T")

_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_RETRYABLE_STATUSES = {408, 425, 429, 500, 502, 503, 504}
_ACCEPT_HEADER = "*/*"


@dataclass(frozen=True, slots=True)
class HttpResult:
    url: str
    final_url: str
    status: int
    headers: Mapping[str, str]
    content: bytes = b""

    @property
    def text(self) -> str:
        encoding = "utf-8"
        content_type = self.headers.get("content-type", "")
        for part in content_type.split(";")[1:]:
            key, _, value = part.strip().partition("=")
            if key.lower() == "charset" and value:
                encoding = value.strip().strip('"')
                break
        try:
            return self.content.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        try:
            return json.loads(self.content)
        except json.JSONDecodeError as exc:
            raise NetworkError(f"invalid JSON response from {redact_url(self.final_url)}") from exc

    def header(self, name: str, default: str | None = None) -> str | None:
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default


@dataclass(slots=True)
class _RetryableStatus(Exception):
    status: int
    url: str
    retry_after: float | None


def _retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return max(0.0, float(value.strip()))
    except ValueError:
        pass
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return max(0.0, (parsed - datetime.now(UTC)).total_seconds())


def _body_snippet(content: bytes, limit: int = 300) -> str:
    return content[:limit].decode("utf-8", errors="replace")


class HttpSession:
    """Request facade bound to one application's effective domain allowlist."""

    def __init__(self, client: HttpClient, guard: UrlGuard) -> None:
        self._client = client
        self._guard = guard

    async def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        max_bytes: int | None = None,
        timeout: float | None = None,
    ) -> HttpResult:
        return await self._client.fetch(
            url,
            guard=self._guard,
            method="GET",
            headers=headers,
            params=params,
            max_bytes=max_bytes,
            timeout=timeout,
        )

    async def head(self, url: str) -> HttpResult:
        return await self._client.fetch(
            url, guard=self._guard, method="HEAD", max_bytes=0, timeout=None
        )

    async def get_text(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        max_bytes: int | None = None,
    ) -> str:
        result = await self.get(url, headers=headers, params=params, max_bytes=max_bytes)
        return result.text

    async def get_json(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        max_bytes: int | None = None,
    ) -> Any:
        result = await self.get(url, headers=headers, params=params, max_bytes=max_bytes)
        return result.json()

    async def download(
        self,
        url: str,
        destination: Path,
        *,
        headers: Mapping[str, str] | None = None,
        expected_size: int | None = None,
        max_bytes: int | None = None,
    ) -> DownloadedFile:
        return await self._client.download(
            url,
            destination,
            guard=self._guard,
            headers=headers,
            expected_size=expected_size,
            max_bytes=max_bytes,
        )


class HttpClient:
    def __init__(
        self,
        settings: HttpSettings,
        guard: UrlGuard,
        *,
        client: httpx.AsyncClient | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self._settings = settings
        self._guard = guard
        self._logger = logger or LOGGER
        self._semaphore = asyncio.Semaphore(settings.concurrency)
        self._download_semaphore = asyncio.Semaphore(settings.download_concurrency)
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(
                connect=settings.connect_timeout_seconds,
                read=settings.timeout_seconds,
                write=settings.timeout_seconds,
                pool=settings.connect_timeout_seconds,
            ),
            limits=httpx.Limits(
                max_connections=settings.concurrency * 2,
                max_keepalive_connections=settings.concurrency,
            ),
            headers={
                "User-Agent": settings.user_agent,
                "Accept": _ACCEPT_HEADER,
                "Accept-Encoding": "gzip, deflate",
            },
            follow_redirects=False,
            verify=settings.verify_tls,
        )

    @property
    def settings(self) -> HttpSettings:
        return self._settings

    def session(self, extra_domains: tuple[str, ...] = ()) -> HttpSession:
        guard = self._guard.with_extra_domains(extra_domains) if extra_domains else self._guard
        return HttpSession(self, guard)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    # ------------------------------------------------------------------
    # Retrieval
    # ------------------------------------------------------------------

    async def fetch(
        self,
        url: str,
        *,
        guard: UrlGuard,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        max_bytes: int | None = None,
        timeout: float | None = None,
    ) -> HttpResult:
        limit = self._settings.max_api_bytes if max_bytes is None else max_bytes
        async with self._semaphore:
            return await self._with_retries(
                lambda: self._fetch_once(
                    url,
                    guard=guard,
                    method=method,
                    headers=headers,
                    params=params,
                    max_bytes=limit,
                    timeout=timeout,
                ),
                url=url,
            )

    async def _fetch_once(
        self,
        url: str,
        *,
        guard: UrlGuard,
        method: str,
        headers: Mapping[str, str] | None,
        params: Mapping[str, str] | None,
        max_bytes: int,
        timeout: float | None,
    ) -> HttpResult:
        current = url
        current_params = params
        current_method = method
        request_headers = {
            "Accept": _ACCEPT_HEADER,
            **(headers or {}),
        }
        request_timeout = httpx.Timeout(
            connect=self._settings.connect_timeout_seconds,
            read=timeout or self._settings.timeout_seconds,
            write=timeout or self._settings.timeout_seconds,
            pool=self._settings.connect_timeout_seconds,
        )
        for _ in range(self._settings.max_redirects + 1):
            await guard.validate(current)
            async with self._client.stream(
                current_method,
                current,
                headers=request_headers,
                params=current_params,
                timeout=request_timeout,
            ) as response:
                status = response.status_code
                if status in _REDIRECT_STATUSES:
                    location = response.headers.get("location")
                    if not location:
                        raise NetworkError(f"redirect without Location from {redact_url(current)}")
                    current = urljoin(str(response.url), location)
                    current_params = None
                    if status == 303:
                        current_method = "GET"
                    continue

                if status in _RETRYABLE_STATUSES:
                    raise _RetryableStatus(
                        status=status,
                        url=current,
                        retry_after=_retry_after_seconds(response.headers.get("retry-after")),
                    )
                body = bytearray()
                if current_method != "HEAD":
                    async for chunk in response.aiter_bytes():
                        if max_bytes and len(body) + len(chunk) > max_bytes:
                            raise DownloadTooLarge(
                                f"response from {redact_url(current)} exceeds {max_bytes} bytes"
                            )
                        body.extend(chunk)
                if status >= 400:
                    raise HttpStatusError(
                        status=status,
                        url=redact_url(current),
                        body_snippet=_body_snippet(bytes(body)),
                    )
                return HttpResult(
                    url=url,
                    final_url=str(response.url),
                    status=status,
                    headers=dict(response.headers),
                    content=bytes(body),
                )
        raise NetworkError(f"too many redirects while fetching {redact_url(url)}")

    # ------------------------------------------------------------------
    # Streaming download
    # ------------------------------------------------------------------

    async def download(
        self,
        url: str,
        destination: Path,
        *,
        guard: UrlGuard,
        headers: Mapping[str, str] | None = None,
        expected_size: int | None = None,
        max_bytes: int | None = None,
    ) -> DownloadedFile:
        limit = min(
            max_bytes if max_bytes is not None else self._settings.max_download_bytes,
            self._settings.max_download_bytes,
        )
        async with self._download_semaphore:
            return await self._with_retries(
                lambda: self._download_once(
                    url,
                    destination,
                    guard=guard,
                    headers=headers,
                    expected_size=expected_size,
                    max_bytes=limit,
                ),
                url=url,
            )

    async def _download_once(
        self,
        url: str,
        destination: Path,
        *,
        guard: UrlGuard,
        headers: Mapping[str, str] | None,
        expected_size: int | None,
        max_bytes: int,
    ) -> DownloadedFile:
        current = url
        request_headers = {"Accept": _ACCEPT_HEADER, **(headers or {})}
        timeout = httpx.Timeout(
            connect=self._settings.connect_timeout_seconds,
            read=self._settings.download_timeout_seconds,
            write=self._settings.download_timeout_seconds,
            pool=self._settings.connect_timeout_seconds,
        )
        destination.parent.mkdir(parents=True, exist_ok=True)
        for _ in range(self._settings.max_redirects + 1):
            await guard.validate(current)
            partial = destination.with_name(destination.name + ".part")
            partial.unlink(missing_ok=True)
            digest = hashlib.sha256()
            size = 0
            try:
                async with self._client.stream(
                    "GET", current, headers=request_headers, timeout=timeout
                ) as response:
                    status = response.status_code
                    if status in _REDIRECT_STATUSES:
                        location = response.headers.get("location")
                        if not location:
                            raise NetworkError(f"redirect without Location from {redact_url(current)}")
                        current = urljoin(str(response.url), location)
                        continue
                    if status in _RETRYABLE_STATUSES:
                        raise _RetryableStatus(
                            status=status,
                            url=current,
                            retry_after=_retry_after_seconds(response.headers.get("retry-after")),
                        )
                    if status >= 400:
                        snippet = _body_snippet(await response.aread())
                        raise HttpStatusError(status=status, url=redact_url(current), body_snippet=snippet)

                    content_length = response.headers.get("content-length")
                    if content_length and content_length.isdigit():
                        announced = int(content_length)
                        if announced > max_bytes:
                            raise DownloadTooLarge(
                                f"upstream announces {announced} bytes, limit is {max_bytes}",
                                url=redact_url(current),
                            )
                        if expected_size is not None and announced != expected_size:
                            raise DownloadError(
                                f"upstream size {announced} does not match expected {expected_size}"
                            )

                    with partial.open("wb") as handle:
                        async for chunk in response.aiter_bytes(chunk_size=256 * 1024):
                            size += len(chunk)
                            if size > max_bytes:
                                raise DownloadTooLarge(
                                    f"download from {redact_url(current)} exceeds {max_bytes} bytes"
                                )
                            digest.update(chunk)
                            handle.write(chunk)
                        handle.flush()

                    if expected_size is not None and size != expected_size:
                        raise DownloadError(
                            f"downloaded {size} bytes but expected {expected_size} from {redact_url(current)}"
                        )
                    partial.replace(destination)
                    return DownloadedFile(
                        path=destination,
                        size=size,
                        sha256=digest.hexdigest(),
                        content_type=response.headers.get("content-type"),
                        final_url=str(response.url),
                    )
            except BaseException:
                partial.unlink(missing_ok=True)
                destination.unlink(missing_ok=True)
                raise
        raise NetworkError(f"too many redirects while downloading {redact_url(url)}")

    # ------------------------------------------------------------------
    # Retry plumbing
    # ------------------------------------------------------------------

    async def _with_retries(self, operation: Callable[[], Awaitable[T]], *, url: str) -> T:
        attempts = self._settings.retries + 1
        last_error: Exception | None = None
        for attempt in range(attempts):
            try:
                return await operation()
            except (_RetryableStatus, httpx.TransportError, httpx.TimeoutException) as exc:
                last_error = exc
                if attempt + 1 >= attempts:
                    break
                delay = self._backoff_delay(attempt, exc)
                self._logger.warning(
                    "retrying upstream request",
                    extra={
                        "context": {
                            "url": redact_url(url),
                            "attempt": attempt + 1,
                            "delay_seconds": round(delay, 2),
                            "error": type(exc).__name__,
                        }
                    },
                )
                await asyncio.sleep(delay)
            except BlockedURL:
                raise
        if isinstance(last_error, _RetryableStatus):
            raise HttpStatusError(
                status=last_error.status, url=redact_url(last_error.url)
            ) from last_error
        raise NetworkError(f"request failed after {attempts} attempts: {redact_url(url)}") from last_error

    def _backoff_delay(self, attempt: int, error: Exception) -> float:
        if isinstance(error, _RetryableStatus) and error.retry_after is not None:
            return min(error.retry_after, self._settings.backoff_max_seconds)
        base = self._settings.backoff_base_seconds * (2**attempt)
        jitter = random.uniform(0, base * 0.25)
        return min(base + jitter, self._settings.backoff_max_seconds)
