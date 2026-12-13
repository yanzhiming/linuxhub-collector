"""APT and RPM repository adapters against synthetic repository metadata."""

from __future__ import annotations

import gzip
import logging

import httpx

from collector.adapters import get_adapter
from collector.adapters.base import SourceContext
from collector.models import PackageFormat, SourceKind, TargetArch
from tests.support import build_app, build_settings, make_http, serve_bytes

LOGGER = logging.getLogger("collector.tests.repos")
SHA256 = "f" * 64

APT_PACKAGES = f"""Package: sample-app
Version: 1.2.3-1
Architecture: amd64
Filename: pool/main/s/sample-app/sample-app_1.2.3-1_amd64.deb
Size: 1234
SHA256: {SHA256}

Package: unrelated
Version: 9.9-1
Architecture: amd64
Filename: pool/main/u/unrelated/unrelated_9.9-1_amd64.deb
Size: 10
SHA256: {'0' * 64}
"""

REPOMD_XML = """<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo">
  <data type="primary">
    <location href="repodata/primary.xml.gz"/>
  </data>
</repomd>
"""

PRIMARY_XML = f"""<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common">
  <package type="rpm">
    <name>sample-app</name>
    <arch>x86_64</arch>
    <version epoch="0" ver="1.2.3" rel="1.el9"/>
    <checksum type="sha256">{SHA256}</checksum>
    <size package="4321"/>
    <location href="Packages/sample-app-1.2.3-1.el9.x86_64.rpm"/>
  </package>
</metadata>
"""


def _context(settings, app, handler):
    client = make_http(settings, handler)
    return SourceContext(app=app, http=client.session(app.allowed_domains()), settings=settings, logger=LOGGER)


async def _close(ctx: SourceContext) -> None:
    await ctx.http._client.aclose()  # type: ignore[attr-defined]


async def test_apt_repository_adapter() -> None:
    settings = build_settings()
    app = build_app(
        formats=["deb"],
        architectures=["x86_64"],
        sources=[
            {
                "name": "apt",
                "kind": "apt_repo",
                "base_url": "https://testserver/apt",
                "dist": "stable",
                "components": ["main"],
                "package": "sample-app",
            }
        ],
    )
    gz = gzip.compress(APT_PACKAGES.encode())

    def handler_gz(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/Packages.xz"):
            return httpx.Response(404)
        if request.url.path.endswith("/Packages.gz"):
            return serve_bytes(gz)
        return httpx.Response(404)

    ctx = _context(settings, app, handler_gz)
    artifacts = await get_adapter(SourceKind.APT_REPO).fetch(ctx, app.sources[0])
    assert len(artifacts) == 1
    artifact = artifacts[0]
    assert artifact.version == "1.2.3-1"
    assert artifact.package_format is PackageFormat.DEB
    assert artifact.arch is TargetArch.X86_64
    assert artifact.sha256 == SHA256
    assert artifact.size == 1234
    assert artifact.url == (
        "https://testserver/apt/pool/main/s/sample-app/sample-app_1.2.3-1_amd64.deb"
    )
    await _close(ctx)


async def test_apt_adapter_reports_missing_package() -> None:
    settings = build_settings()
    app = build_app(
        formats=["deb"],
        architectures=["x86_64"],
        sources=[
            {
                "name": "apt",
                "kind": "apt_repo",
                "base_url": "https://testserver/apt",
                "dist": "stable",
                "package": "does-not-exist",
            }
        ],
    )
    gz = gzip.compress(APT_PACKAGES.encode())

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/Packages.gz"):
            return serve_bytes(gz)
        return httpx.Response(404)

    ctx = _context(settings, app, handler)
    from collector.errors import SourceUnavailable

    try:
        await get_adapter(SourceKind.APT_REPO).fetch(ctx, app.sources[0])
    except SourceUnavailable:
        pass
    else:  # pragma: no cover - explicit failure
        raise AssertionError("missing APT package should be reported")
    await _close(ctx)


async def test_rpm_repomd_adapter() -> None:
    settings = build_settings()
    app = build_app(
        formats=["rpm"],
        architectures=["x86_64"],
        sources=[
            {
                "name": "rpm",
                "kind": "rpm_repo",
                "base_url": "https://testserver/rpm-repo",
                "package": "sample-app",
            }
        ],
    )
    primary_gz = gzip.compress(PRIMARY_XML.encode())

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rpm-repo/repodata/repomd.xml":
            return serve_bytes(REPOMD_XML.encode(), headers={"content-type": "application/xml"})
        if request.url.path == "/rpm-repo/repodata/primary.xml.gz":
            return serve_bytes(primary_gz)
        return httpx.Response(404)

    ctx = _context(settings, app, handler)
    artifacts = await get_adapter(SourceKind.RPM_REPO).fetch(ctx, app.sources[0])
    assert len(artifacts) == 1
    artifact = artifacts[0]
    assert artifact.version == "1.2.3-1.el9"
    assert artifact.package_format is PackageFormat.RPM
    assert artifact.arch is TargetArch.X86_64
    assert artifact.sha256 == SHA256
    assert artifact.size == 4321
    assert artifact.url == (
        "https://testserver/rpm-repo/Packages/sample-app-1.2.3-1.el9.x86_64.rpm"
    )
    await _close(ctx)


async def test_rpm_directory_listing_adapter() -> None:
    settings = build_settings()
    app = build_app(
        formats=["rpm"],
        architectures=["x86_64"],
        sources=[
            {
                "name": "rpm-dir",
                "kind": "rpm_repo",
                "mode": "directory",
                "base_url": "https://testserver/rpm-dir/",
                "package": "sample-app",
            }
        ],
    )
    html = """
    <html><body>
      <a href="sample-app-2.0.0-1.x86_64.rpm">sample-app-2.0.0-1.x86_64.rpm</a>
      <a href="other-1.0-1.x86_64.rpm">other</a>
    </body></html>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/rpm-dir/"
        return serve_bytes(html.encode())

    ctx = _context(settings, app, handler)
    artifacts = await get_adapter(SourceKind.RPM_REPO).fetch(ctx, app.sources[0])
    assert len(artifacts) == 1
    assert artifacts[0].version == "2.0.0-1"
    assert artifacts[0].arch is TargetArch.X86_64
    assert artifacts[0].url == "https://testserver/rpm-dir/sample-app-2.0.0-1.x86_64.rpm"
    await _close(ctx)
