"""GitHub Releases adapter."""

from __future__ import annotations

import os
from datetime import datetime

from collector.adapters.base import Adapter, SourceContext, register
from collector.adapters.helpers import (
    apply_match_rules,
    infer_arch_from_name,
    infer_format_from_name,
    make_artifact,
)
from collector.config.schema import GithubReleaseSource
from collector.errors import HttpStatusError, SourceError, SourceUnavailable
from collector.models import Artifact, SourceKind
from collector.util.urls import expand_headers

GITHUB_ACCEPT = "application/vnd.github+json"


def parse_iso_datetime(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


class GithubReleaseAdapter(Adapter):
    kind = SourceKind.GITHUB_RELEASE

    async def fetch(self, ctx: SourceContext, source: GithubReleaseSource) -> list[Artifact]:
        token = os.environ.get(source.token_env) if source.token_env else None
        headers = {
            "Accept": GITHUB_ACCEPT,
            "X-GitHub-Api-Version": "2022-11-28",
            **expand_headers(source.headers),
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        endpoint = f"{source.api_base.rstrip('/')}/repos/{source.repo}/releases"
        artifacts: list[Artifact] = []
        for page in range(1, source.max_pages + 1):
            try:
                payload = await ctx.http.get_json(
                    endpoint, headers=headers, params={"per_page": "100", "page": str(page)}
                )
            except HttpStatusError as exc:
                if exc.status == 404:
                    raise SourceUnavailable(f"GitHub repository {source.repo!r} was not found") from exc
                if exc.status in {401, 403}:
                    raise SourceUnavailable(
                        f"GitHub API rejected the request for {source.repo!r} "
                        f"(HTTP {exc.status}); configure LINUXHUB_GITHUB_TOKEN or retry later",
                        status=exc.status,
                    ) from exc
                raise
            if not isinstance(payload, list):
                raise SourceError(f"unexpected GitHub Releases payload for {source.repo!r}")
            for release in payload:
                if not isinstance(release, dict):
                    continue
                if release.get("draft") and not source.include_drafts:
                    continue
                prerelease = bool(release.get("prerelease"))
                if prerelease and not (source.include_prerelease or ctx.app.release.allow_prerelease):
                    continue
                version = str(release.get("tag_name") or "").strip()
                if source.tag_strip_prefix and version.startswith(source.tag_strip_prefix):
                    version = version[len(source.tag_strip_prefix) :]
                if not version:
                    continue
                published_at = parse_iso_datetime(release.get("published_at"))
                for asset in release.get("assets") or []:
                    if not isinstance(asset, dict):
                        continue
                    name = str(asset.get("name") or "")
                    url = str(asset.get("browser_download_url") or "")
                    if not name or not url:
                        continue
                    package_format = infer_format_from_name(name)
                    if package_format is None:
                        continue
                    size = asset.get("size")
                    digest = asset.get("digest")
                    sha256 = digest.split(":", 1)[1] if isinstance(digest, str) and ":" in digest else None
                    artifact = make_artifact(
                        version=version,
                        url=url,
                        filename=name,
                        package_format=package_format,
                        arch=infer_arch_from_name(name),
                        size=size if isinstance(size, int) else None,
                        sha256=sha256,
                        source_name=source.name,
                        prerelease=prerelease,
                        metadata={
                            "release_id": release.get("id"),
                            "tag": release.get("tag_name"),
                            "prerelease": prerelease,
                        },
                    )
                    if artifact is not None:
                        artifacts.append(artifact)
            if len(payload) < 100:
                break
        return apply_match_rules(ctx.app, source, artifacts, logger=ctx.logger, max_candidates=ctx.max_candidates)


register(GithubReleaseAdapter())
