"""Async HTTP client: retries, redirects, size limits and streaming hashes."""

from __future__ import annotations

import hashlib
from pathlib import Path

import httpx
import pytest

from collector.errors import BlockedURL, DownloadError, DownloadTooLarge, HttpStatusError, NetworkError
from tests.support import make_http, serve_bytes, build_settings


async def test_fetch_json_and_text() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/releases"
        return httpx.Response(
            200,
            content=b'{"version":"1.2.3"}',
            headers={"content-type": "application/json; charset=utf-8"},
        )

    client = make_http(build_settings(), handler)
    session = client.session()
    assert (await session.get_json("https://testserver/api/releases"))["version"] == "1.2.3"
    assert (await session.get_text("https://testserver/api/releases")) == '{"version":"1.2.3"}'
    await client.aclose()


async def test_retry_on_503_then_success() -> None:
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] == 1:
            return httpx.Response(503, headers={"retry-after": "0"})
        return serve_bytes(b"ok")

    client = make_http(build_settings(), handler)
    result = await client.session().get("https://testserver/file")
    assert result.text == "ok"
    assert calls["count"] == 2
    await client.aclose()


async def test_retry_exhaustion_becomes_http_status_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    client = make_http(build_settings(), handler)
    with pytest.raises(HttpStatusError) as info:
        await client.session().get("https://testserver/file")
    assert info.value.status == 503
    await client.aclose()


async def test_404_is_not_retried() -> None:
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(404, content=b"missing")

    client = make_http(build_settings(), handler)
    with pytest.raises(HttpStatusError) as info:
        await client.session().get("https://testserver/missing")
    assert info.value.status == 404
    assert info.value.body_snippet == "missing"
    assert calls["count"] == 1
    await client.aclose()


async def test_redirects_are_followed_but_validated() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "testserver":
            return httpx.Response(302, headers={"location": "https://downloads.example.com/file.deb"})
        return serve_bytes(b"payload")

    client = make_http(build_settings(), handler)
    result = await client.session().get("https://testserver/redirect")
    assert result.content == b"payload"
    assert result.final_url == "https://downloads.example.com/file.deb"
    await client.aclose()


async def test_redirect_to_unknown_domain_is_blocked() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://evil.test/file"})

    client = make_http(build_settings(), handler)
    with pytest.raises(BlockedURL):
        await client.session().get("https://testserver/redirect")
    await client.aclose()


async def test_too_many_redirects() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://testserver/loop"})

    client = make_http(build_settings(), handler)
    with pytest.raises(NetworkError):
        await client.session().get("https://testserver/loop")
    await client.aclose()


async def test_download_streams_and_hashes(tmp_path: Path) -> None:
    payload = b"x" * 200_000

    def handler(request: httpx.Request) -> httpx.Response:
        return serve_bytes(payload)

    client = make_http(build_settings(), handler)
    destination = tmp_path / "package.deb"
    result = await client.session().download(
        "https://testserver/package.deb", destination, expected_size=len(payload)
    )
    assert result.path == destination
    assert result.size == len(payload)
    assert result.sha256 == hashlib.sha256(payload).hexdigest()
    assert destination.read_bytes() == payload
    assert not destination.with_name("package.deb.part").exists()
    await client.aclose()


async def test_download_enforces_size_limit(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return serve_bytes(b"y" * 1024)

    client = make_http(build_settings(), handler)
    destination = tmp_path / "package.deb"
    with pytest.raises(DownloadTooLarge):
        await client.session().download(
            "https://testserver/package.deb", destination, max_bytes=16
        )
    assert not destination.exists()
    await client.aclose()


async def test_download_size_mismatch_is_rejected(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return serve_bytes(b"z" * 100)

    client = make_http(build_settings(), handler)
    with pytest.raises(DownloadError):
        await client.session().download(
            "https://testserver/package.deb", tmp_path / "package.deb", expected_size=99
        )
    await client.aclose()


async def test_download_http_error_cleans_partial_file(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, content=b"denied")

    client = make_http(build_settings(), handler)
    destination = tmp_path / "package.deb"
    with pytest.raises(HttpStatusError):
        await client.session().download("https://testserver/package.deb", destination)
    assert not destination.exists()
    assert not destination.with_name("package.deb.part").exists()
    await client.aclose()


async def test_head_request_has_no_body() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "HEAD"
        return httpx.Response(200, headers={"content-length": "1234"})

    client = make_http(build_settings(), handler)
    result = await client.session().head("https://testserver/package.deb")
    assert result.content == b""
    await client.aclose()
