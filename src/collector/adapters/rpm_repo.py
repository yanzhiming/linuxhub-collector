"""RPM repository adapter (repomd metadata or HTML directory listing)."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from urllib.parse import urlsplit

from bs4 import BeautifulSoup
from defusedxml import ElementTree as SafeET

from collector.adapters.base import Adapter, SourceContext, register
from collector.adapters.helpers import (
    apply_match_rules,
    make_artifact,
)
from collector.config.schema import RpmRepoSource
from collector.errors import SourceError, SourceUnavailable
from collector.models import Artifact, PackageFormat, SourceKind
from collector.security.repo_signatures import RepoSignatureVerifier
from collector.util.arch import normalize_arch
from collector.util.compression import decompress_bytes
from collector.util.urls import absolute_url, filename_from_url

_RPM_FILENAME_RE = re.compile(
    r"^(?P<name>.+)-(?P<version>[^-/]+)-(?P<release>[^-/]+)\.(?P<arch>[^./]+)\.rpm$"
)


def _localname(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _first_child(element: object, name: str) -> object | None:
    for child in list(element):  # type: ignore[arg-type]
        if _localname(child.tag) == name:
            return child
    return None


def _text(element: object, name: str) -> str | None:
    child = _first_child(element, name)
    if child is None:
        return None
    return (child.text or "").strip()  # type: ignore[attr-defined]


class RpmRepoAdapter(Adapter):
    kind = SourceKind.RPM_REPO

    async def _repomd_artifacts(
        self, ctx: SourceContext, source: RpmRepoSource
    ) -> list[Artifact]:
        required = ctx.settings.security.rpm_require_signature
        if required:
            verifier = RepoSignatureVerifier(ctx.settings.security)
            repomd_bytes = await verifier.verify_repomd(
                ctx.http,
                base_url=source.base_url,
                repomd_path=source.repomd_path,
                keyring=None,
                required=True,
            )
        else:
            repomd_url = f"{source.base_url.rstrip('/')}/{source.repomd_path.lstrip('/')}"
            repomd_bytes = (await ctx.http.get(repomd_url, max_bytes=ctx.settings.http.max_repo_bytes)).content

        try:
            repomd_root = SafeET.fromstring(repomd_bytes)
        except SafeET.ParseError as exc:
            raise SourceError(f"invalid repomd.xml from {source.base_url}: {exc}") from exc

        primary_href: str | None = None
        for element in repomd_root.iter():
            if _localname(element.tag) != "data" or element.get("type") != "primary":
                continue
            location = _first_child(element, "location")
            if location is not None:
                primary_href = location.get("href")
        if not primary_href:
            raise SourceError(f"repomd.xml at {source.base_url} has no primary metadata entry")

        primary_url = absolute_url(f"{source.base_url.rstrip('/')}/", primary_href)
        suffix = Path(urlsplit(primary_href).path).suffix.lower()
        if suffix == ".zst":
            raise SourceError(
                "zstd-compressed RPM metadata is not supported by this build; "
                "use a repository that also serves gz/xz metadata"
            )
        response = await ctx.http.get(primary_url, max_bytes=ctx.settings.http.max_repo_bytes)
        try:
            primary_xml = decompress_bytes(response.content, suffix)
        except SourceError:
            raise
        try:
            primary_root = SafeET.fromstring(primary_xml)
        except SafeET.ParseError as exc:
            raise SourceError(f"invalid primary metadata from {primary_url}: {exc}") from exc

        artifacts: list[Artifact] = []
        matched = False
        for package in primary_root.iter():
            if _localname(package.tag) != "package" or package.get("type") != "rpm":
                continue
            name = _text(package, "name")
            if not name or not fnmatch.fnmatchcase(name, source.package):
                continue
            matched = True
            arch_raw = _text(package, "arch")
            arch = normalize_arch(arch_raw)
            if arch is None:
                ctx.logger.debug("skipping RPM package with unsupported architecture %r", arch_raw)
                continue
            version_element = _first_child(package, "version")
            if version_element is None:
                continue
            epoch = version_element.get("epoch") or "0"
            version = version_element.get("ver") or ""
            release = version_element.get("rel") or ""
            if not version:
                continue
            evr = f"{version}-{release}" if release else version
            if epoch.isdigit() and int(epoch) > 0:
                evr = f"{epoch}:{evr}"

            checksum_element = _first_child(package, "checksum")
            sha256 = None
            if checksum_element is not None and checksum_element.get("type") == "sha256":
                sha256 = (checksum_element.text or "").strip()

            size_element = _first_child(package, "size")
            size = None
            if size_element is not None:
                raw_size = size_element.get("package")
                size = int(raw_size) if raw_size and raw_size.isdigit() else None

            location = _first_child(package, "location")
            href = location.get("href") if location is not None else None
            if not href:
                continue
            url = absolute_url(f"{source.base_url.rstrip('/')}/", href)
            artifact = make_artifact(
                version=evr,
                url=url,
                filename=filename_from_url(href),
                package_format=PackageFormat.RPM,
                arch=arch,
                size=size,
                sha256=sha256,
                source_name=source.name,
                metadata={
                    "rpm_package": name,
                    "epoch": epoch,
                    "version": version,
                    "release": release,
                    "primary_index": primary_url,
                },
            )
            if artifact is not None:
                artifacts.append(artifact)

        if not matched:
            raise SourceUnavailable(
                f"RPM repository {source.base_url} does not list package {source.package!r}"
            )
        return artifacts

    async def _directory_artifacts(
        self, ctx: SourceContext, source: RpmRepoSource
    ) -> list[Artifact]:
        index_url = source.index_url or source.base_url
        html = await ctx.http.get_text(index_url, max_bytes=ctx.settings.http.max_repo_bytes)
        soup = BeautifulSoup(html, "lxml")
        artifacts: list[Artifact] = []
        for anchor in soup.find_all("a", href=True):
            href = str(anchor["href"])
            if not href.lower().endswith(".rpm"):
                continue
            filename = filename_from_url(href)
            match = _RPM_FILENAME_RE.match(filename)
            if not match or not fnmatch.fnmatchcase(match.group("name"), source.package):
                continue
            arch = normalize_arch(match.group("arch"))
            if arch is None:
                continue
            version = f"{match.group('version')}-{match.group('release')}"
            artifact = make_artifact(
                version=version,
                url=absolute_url(index_url, href),
                filename=filename,
                package_format=PackageFormat.RPM,
                arch=arch,
                source_name=source.name,
                metadata={"rpm_package": match.group("name"), "directory_index": index_url},
            )
            if artifact is not None:
                artifacts.append(artifact)
        if not artifacts:
            raise SourceUnavailable(
                f"no {source.package!r} RPM links found in directory listing {index_url}"
            )
        return artifacts

    async def fetch(self, ctx: SourceContext, source: RpmRepoSource) -> list[Artifact]:
        if source.mode == "directory":
            artifacts = await self._directory_artifacts(ctx, source)
        else:
            artifacts = await self._repomd_artifacts(ctx, source)

        if source.source_archs:
            allowed = set(source.source_archs)
            artifacts = [artifact for artifact in artifacts if artifact.arch in allowed]
        return apply_match_rules(
            ctx.app, source, artifacts, logger=ctx.logger, max_candidates=ctx.max_candidates
        )


register(RpmRepoAdapter())
