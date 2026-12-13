"""GitLab Releases adapter (gitlab.com or self-hosted)."""

from __future__ import annotations

import os
from urllib.parse import quote

from collector.adapters.base import Adapter, SourceContext, register
from collector.adapters.github import parse_iso_datetime
from collector.adapters.helpers import (
    apply_match_rules,
    infer_arch_from_name,
    infer_format_from_name,
    make_artifact,
)
from collector.config.schema import GitlabReleaseSource
from collector.errors import HttpStatusError, SourceError, SourceUnavailable
from collector.models import Artifact, SourceKind
from collector.util.urls import expand_headers


class GitlabReleaseAdapter(Adapter):
    kind = SourceKind.GITLAB_RELEASE

    async def fetch(self, ctx: SourceContext, source: GitlabReleaseSource) -> list[Artifact]:
        token = os.environ.get(source.token_env) if source.token_env else None
        headers = {"Accept": "application/json", **expand_headers(source.headers)}
        if token:
            headers["PRIVATE-TOKEN"] = token

        project = quote(source.project, safe="")
        endpoint = f"{source.host.rstrip('/')}/api/v4/projects/{project}/releases"
        artifacts: list[Artifact] = []
        for page in range(1, 6):
            try:
                payload = await ctx.http.get_json(
                    endpoint, headers=headers, params={"per_page": "100", "page": str(page)}
                )
            except HttpStatusError as exc:
                if exc.status == 404:
                    raise SourceUnavailable(f"GitLab project {source.project!r} was not found") from exc
                if exc.status in {401, 403}:
                    raise SourceUnavailable(
                        f"GitLab API rejected the request for {source.project!r} (HTTP {exc.status})",
                        status=exc.status,
                    ) from exc
                raise
            if not isinstance(payload, list):
                raise SourceError(f"unexpected GitLab Releases payload for {source.project!r}")
            for release in payload:
                if not isinstance(release, dict):
                    continue
                if release.get("upcoming_release") and not source.include_upcoming:
                    continue
                version = str(release.get("tag_name") or "").strip()
                if source.tag_strip_prefix and version.startswith(source.tag_strip_prefix):
                    version = version[len(source.tag_strip_prefix) :]
                if not version:
                    continue
                published_at = parse_iso_datetime(release.get("released_at"))
                assets = release.get("assets") or {}
                links = assets.get("links") if isinstance(assets, dict) else None
                for link in links or []:
                    if not isinstance(link, dict):
                        continue
                    name = str(link.get("name") or "")
                    url = str(link.get("direct_asset_url") or link.get("url") or "")
                    if not name or not url:
                        continue
                    package_format = infer_format_from_name(name)
                    if package_format is None:
                        continue
                    artifact = make_artifact(
                        version=version,
                        url=url,
                        filename=name,
                        package_format=package_format,
                        arch=infer_arch_from_name(name),
                        source_name=source.name,
                        metadata={"tag": release.get("tag_name"), "link_type": link.get("link_type")},
                    )
                    if artifact is not None:
                        artifacts.append(artifact)
            if len(payload) < 100:
                break
        if not artifacts:
            raise SourceUnavailable(f"GitLab project {source.project!r} exposes no DEB/RPM release assets")
        return apply_match_rules(ctx.app, source, artifacts, logger=ctx.logger, max_candidates=ctx.max_candidates)


register(GitlabReleaseAdapter())
