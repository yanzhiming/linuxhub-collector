"""APT (Debian) repository adapter: Packages index parsing + optional GPG check."""

from __future__ import annotations

import fnmatch

from collector.adapters.base import Adapter, SourceContext, register
from collector.adapters.helpers import (
    apply_match_rules,
    make_artifact,
    parse_size,
)
from collector.config.schema import AptRepoSource
from collector.errors import HttpStatusError, SourceUnavailable
from collector.models import Artifact, PackageFormat, SourceKind, TargetArch
from collector.security.repo_signatures import RepoSignatureVerifier
from collector.util.arch import format_arch, normalize_arch
from collector.util.compression import decompress_bytes
from collector.util.deb822 import parse_deb822
from collector.util.urls import absolute_url

_INDEX_SUFFIXES = (".xz", ".gz", ".bz2", "")


class AptRepoAdapter(Adapter):
    kind = SourceKind.APT_REPO

    async def _fetch_indexes(
        self, ctx: SourceContext, source: AptRepoSource, arch: TargetArch | None
    ) -> list[tuple[str, list[dict[str, str]]]]:
        base = source.base_url.rstrip("/")
        if source.flat:
            index_bases = [f"{base}"]
        else:
            native = format_arch(arch, PackageFormat.DEB) if arch else "amd64"
            components = source.components or ("main",)
            index_bases = [
                f"{base}/dists/{source.dist.strip('/')}/{component}/binary-{native}"
                for component in components
            ]

        results: list[tuple[str, list[dict[str, str]]]] = []
        for index_base in index_bases:
            for suffix in _INDEX_SUFFIXES:
                url = f"{index_base}/Packages{suffix}"
                try:
                    response = await ctx.http.get(url, max_bytes=ctx.settings.http.max_repo_bytes)
                except HttpStatusError as exc:
                    if exc.status in {403, 404}:
                        continue
                    raise
                content = decompress_bytes(response.content, suffix)
                results.append((url, parse_deb822(content.decode("utf-8", errors="replace"))))
                break
        return results

    async def fetch(self, ctx: SourceContext, source: AptRepoSource) -> list[Artifact]:
        required = (
            source.require_signature
            if source.require_signature is not None
            else ctx.settings.security.apt_require_signature
        )
        if required:
            verifier = RepoSignatureVerifier(ctx.settings.security)
            await verifier.verify_apt_release(
                ctx.http,
                base_url=source.base_url,
                dist=source.dist,
                keyring=source.keyring,
                required=True,
            )

        requested_arches = list(source.source_archs or ctx.app.architectures)
        native_arches = [arch for arch in requested_arches if arch is not TargetArch.ALL]
        if not native_arches:
            native_arches = [TargetArch.X86_64, TargetArch.AARCH64]
        arch_keys: list[TargetArch | None] = [None] if source.flat else native_arches

        artifacts: list[Artifact] = []
        indexes_found = 0
        matched_package = False
        for arch in arch_keys:
            for index_url, stanzas in await self._fetch_indexes(ctx, source, arch):
                indexes_found += 1
                for stanza in stanzas:
                    package_name = stanza.get("Package", "")
                    if not fnmatch.fnmatchcase(package_name, source.package):
                        continue
                    matched_package = True
                    arch_value = normalize_arch(stanza.get("Architecture"))
                    if arch_value is None:
                        ctx.logger.debug("skipping APT stanza with unsupported architecture %r", stanza.get("Architecture"))
                        continue
                    if arch_value is TargetArch.ALL and not source.include_arch_all:
                        continue
                    version = stanza.get("Version", "").strip()
                    filename = stanza.get("Filename", "").strip()
                    if not version or not filename:
                        continue
                    url = absolute_url(f"{source.base_url.rstrip('/')}/", filename)
                    artifact = make_artifact(
                        version=version,
                        url=url,
                        filename=url.rsplit("/", 1)[-1],
                        package_format=PackageFormat.DEB,
                        arch=arch_value,
                        size=parse_size(stanza.get("Size")),
                        sha256=stanza.get("SHA256"),
                        source_name=source.name,
                        metadata={
                            "apt_package": package_name,
                            "apt_index": index_url,
                            "component": stanza.get("Component"),
                            "depends": stanza.get("Depends"),
                        },
                    )
                    if artifact is not None:
                        artifacts.append(artifact)

        if indexes_found == 0:
            raise SourceUnavailable(
                f"no APT Packages index could be fetched from {source.base_url} "
                f"(dist={source.dist or '-'})"
            )
        if not matched_package:
            raise SourceUnavailable(
                f"APT repository {source.base_url} does not list package {source.package!r}"
            )
        return apply_match_rules(
            ctx.app, source, artifacts, logger=ctx.logger, max_candidates=ctx.max_candidates
        )


register(AptRepoAdapter())
