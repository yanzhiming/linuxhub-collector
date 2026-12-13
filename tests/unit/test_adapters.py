"""Adapters: GitHub, direct, JSON API, Electron, HTML and shared filtering."""

from __future__ import annotations

import json
import logging

import httpx
import pytest

from collector.adapters import get_adapter
from collector.adapters.base import SourceContext
from collector.adapters.helpers import apply_match_rules, make_artifact, parse_size
from collector.config.schema import AppRule
from collector.errors import SourceUnavailable
from collector.models import PackageFormat, SourceKind, TargetArch
from collector.settings import Settings
from tests.support import build_app, build_settings, make_http, serve_bytes

LOGGER = logging.getLogger("collector.tests.adapters")


def _context(settings: Settings, app: AppRule, handler) -> SourceContext:
    client = make_http(settings, handler)
    return SourceContext(app=app, http=client.session(app.allowed_domains()), settings=settings, logger=LOGGER)


async def _close(ctx: SourceContext) -> None:
    await ctx.http._client.aclose()  # type: ignore[attr-defined]


async def test_github_release_adapter() -> None:
    settings = build_settings()
    app = build_app(
        sources=[
            {
                "name": "github",
                "kind": "github_release",
                "repo": "acme/sample-app",
                "token_env": None,
            }
        ]
    )
    digest = "a" * 64
    payload = [
        {
            "id": 7,
            "tag_name": "v2.0.0",
            "draft": False,
            "prerelease": False,
            "published_at": "2025-01-01T00:00:00Z",
            "assets": [
                {
                    "name": "sample-app_2.0.0_amd64.deb",
                    "browser_download_url": (
                        "https://github.com/acme/sample-app/releases/download/v2.0.0/"
                        "sample-app_2.0.0_amd64.deb"
                    ),
                    "size": 1234,
                    "digest": f"sha256:{digest}",
                },
                {"name": "sample-app_2.0.0.AppImage", "browser_download_url": "https://github.com/x"},
            ],
        }
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/repos/acme/sample-app/releases"
        return serve_bytes(json.dumps(payload).encode(), headers={"content-type": "application/json"})

    ctx = _context(settings, app, handler)
    artifacts = await get_adapter(SourceKind.GITHUB_RELEASE).fetch(ctx, app.sources[0])
    assert len(artifacts) == 1
    artifact = artifacts[0]
    assert artifact.version == "2.0.0"
    assert artifact.package_format is PackageFormat.DEB
    assert artifact.arch is TargetArch.X86_64
    assert artifact.sha256 == digest
    assert artifact.size == 1234
    await _close(ctx)


async def test_github_adapter_hides_missing_repository() -> None:
    settings = build_settings()
    app = build_app(
        sources=[
            {"name": "github", "kind": "github_release", "repo": "acme/missing", "token_env": None}
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    ctx = _context(settings, app, handler)
    with pytest.raises(SourceUnavailable):
        await get_adapter(SourceKind.GITHUB_RELEASE).fetch(ctx, app.sources[0])
    await _close(ctx)


async def test_direct_adapter_infers_version_from_filename() -> None:
    settings = build_settings()
    app = build_app()

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover - not requested
        raise AssertionError("direct adapter must not fetch the installer")

    ctx = _context(settings, app, handler)
    artifacts = await get_adapter(SourceKind.DIRECT).fetch(ctx, app.sources[0])
    assert len(artifacts) == 1
    assert artifacts[0].version == "1.2.3"
    assert artifacts[0].filename == "sample-app_1.2.3-1_amd64.deb"
    await _close(ctx)


async def test_direct_adapter_with_version_endpoint_and_checksum() -> None:
    settings = build_settings()
    app = build_app(
        sources=[
            {
                "name": "direct",
                "kind": "direct",
                "url_template": "https://testserver/sample-app_{version}_amd64.deb",
                "version_url": "https://testserver/version.txt",
                "version_regex": r"version=([0-9.]+)",
                "sha256_url_template": "https://testserver/sample-app_{version}_amd64.deb.sha256",
            }
        ]
    )
    digest = "c" * 64

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/version.txt":
            return serve_bytes(b"version=9.9.9\n")
        if request.url.path.endswith(".sha256"):
            return serve_bytes(f"{digest}  sample-app_9.9.9_amd64.deb\n".encode())
        raise AssertionError(request.url)

    ctx = _context(settings, app, handler)
    artifacts = await get_adapter(SourceKind.DIRECT).fetch(ctx, app.sources[0])
    assert artifacts[0].version == "9.9.9"
    assert artifacts[0].sha256 == digest
    assert artifacts[0].url == "https://testserver/sample-app_9.9.9_amd64.deb"
    await _close(ctx)


async def test_json_api_adapter_with_mapping() -> None:
    settings = build_settings()
    digest = "b" * 64
    app = build_app(
        sources=[
            {
                "name": "json",
                "kind": "json_api",
                "url": "https://testserver/releases.json",
                "mapping": {
                    "items": "releases",
                    "version": "version",
                    "url": "url",
                    "filename": "file",
                    "sha256": "digest",
                    "size": "size",
                    "arch": "arch",
                },
                "arch_map": {"amd64": "x86_64"},
            }
        ]
    )
    payload = {
        "releases": [
            {
                "version": "3.1.0",
                "url": "https://testserver/sample-app_3.1.0_amd64.deb",
                "file": "sample-app_3.1.0_amd64.deb",
                "digest": digest,
                "size": "1.5 MB",
                "arch": "amd64",
            }
        ]
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/releases.json"
        return serve_bytes(json.dumps(payload).encode())

    ctx = _context(settings, app, handler)
    artifacts = await get_adapter(SourceKind.JSON_API).fetch(ctx, app.sources[0])
    assert len(artifacts) == 1
    assert artifacts[0].version == "3.1.0"
    assert artifacts[0].package_format is PackageFormat.DEB
    assert artifacts[0].arch is TargetArch.X86_64
    assert artifacts[0].sha256 == digest
    assert artifacts[0].size == 1_500_000
    await _close(ctx)


async def test_electron_adapter_ignores_non_package_artifacts() -> None:
    settings = build_settings()
    app = build_app(
        formats=["deb"],
        sources=[
            {
                "name": "electron",
                "kind": "electron",
                "channel_url": "https://testserver/latest-linux.yml",
                "format": "deb",
            }
        ],
    )
    feed = "\n".join(
        [
            "version: 4.0.0",
            "files:",
            "  - url: Sample-App-4.0.0.AppImage",
            "    sha512: " + "d" * 128,
            "  - url: sample-app_4.0.0_amd64.deb",
            "    sha512: " + "e" * 128,
            "    size: 2048",
            "",
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/latest-linux.yml"
        return serve_bytes(feed.encode())

    ctx = _context(settings, app, handler)
    artifacts = await get_adapter(SourceKind.ELECTRON).fetch(ctx, app.sources[0])
    assert [artifact.filename for artifact in artifacts] == ["sample-app_4.0.0_amd64.deb"]
    assert artifacts[0].package_format is PackageFormat.DEB
    assert artifacts[0].version == "4.0.0"
    assert artifacts[0].sha512 == "e" * 128
    await _close(ctx)


async def test_html_adapter_uses_css_selectors() -> None:
    settings = build_settings()
    app = build_app(
        sources=[
            {
                "name": "html",
                "kind": "html",
                "page_url": "https://testserver/download",
                "selectors": {
                    "item": "tr.release",
                    "version": "td.version",
                    "link": "a.download",
                    "filename": "td.filename",
                    "arch": "td.arch",
                },
            }
        ]
    )
    html = """
    <html><body><table>
      <tr class="release">
        <td class="version">5.0.0</td>
        <td class="arch">amd64</td>
        <td class="filename">sample-app_5.0.0_amd64.deb</td>
        <td><a class="download" href="/files/sample-app_5.0.0_amd64.deb">deb</a></td>
      </tr>
      <tr class="release">
        <td class="version">5.0.0</td>
        <td class="arch">x86_64</td>
        <td class="filename">sample-app-5.0.0.x86_64.rpm</td>
        <td><a class="download" href="/files/sample-app-5.0.0.x86_64.rpm">rpm</a></td>
      </tr>
    </table></body></html>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        return serve_bytes(html.encode(), headers={"content-type": "text/html; charset=utf-8"})

    ctx = _context(settings, app, handler)
    artifacts = await get_adapter(SourceKind.HTML).fetch(ctx, app.sources[0])
    assert len(artifacts) == 1
    assert artifacts[0].package_format is PackageFormat.DEB
    assert artifacts[0].version == "5.0.0"
    assert artifacts[0].arch is TargetArch.X86_64
    assert artifacts[0].url == "https://testserver/files/sample-app_5.0.0_amd64.deb"
    await _close(ctx)


def test_match_rules_filter_arch_format_and_prerelease() -> None:
    app = build_app(formats=["deb"], architectures=["x86_64"])
    source = app.sources[0]
    candidates = [
        make_artifact(
            version="1.0.0",
            url="https://testserver/sample-app_1.0.0_amd64.deb",
            package_format=PackageFormat.DEB,
            arch=TargetArch.X86_64,
        ),
        make_artifact(
            version="1.0.0",
            url="https://testserver/sample-app_1.0.0_arm64.deb",
            package_format=PackageFormat.DEB,
            arch=TargetArch.AARCH64,
        ),
        make_artifact(
            version="1.1.0-rc1",
            url="https://testserver/sample-app_1.1.0-rc1_amd64.deb",
            package_format=PackageFormat.DEB,
            arch=TargetArch.X86_64,
        ),
        make_artifact(
            version="1.0.0",
            url="https://testserver/sample-app-1.0.0.x86_64.rpm",
            package_format=PackageFormat.RPM,
            arch=TargetArch.X86_64,
        ),
    ]
    accepted = [candidate for candidate in candidates if candidate is not None]
    filtered = apply_match_rules(app, source, accepted, logger=LOGGER)
    assert [artifact.url for artifact in filtered] == [
        "https://testserver/sample-app_1.0.0_amd64.deb"
    ]


def test_parse_size_units() -> None:
    assert parse_size("1024") == 1024
    assert parse_size("1 KB") == 1000
    assert parse_size("2MiB") == 2 * 1024 * 1024
    assert parse_size("bad") is None
    assert parse_size(-5) is None
