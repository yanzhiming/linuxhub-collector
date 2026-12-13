"""Electron auto-update feed adapter (latest-linux.yml / .json)."""

from __future__ import annotations

import yaml

from collector.adapters.base import Adapter, SourceContext, register
from collector.adapters.helpers import (
    apply_match_rules,
    infer_arch_from_name,
    infer_format_from_name,
    make_artifact,
    parse_size,
)
from collector.config.schema import ElectronSource
from collector.errors import SourceError, SourceUnavailable
from collector.models import Artifact, SourceKind
from collector.util.urls import absolute_url, filename_from_url


class ElectronAdapter(Adapter):
    kind = SourceKind.ELECTRON

    async def fetch(self, ctx: SourceContext, source: ElectronSource) -> list[Artifact]:
        text = await ctx.http.get_text(
            source.channel_url, max_bytes=ctx.settings.http.max_api_bytes
        )
        try:
            feed = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise SourceError(f"invalid Electron update feed at {source.channel_url}: {exc}") from exc
        if not isinstance(feed, dict):
            raise SourceUnavailable(f"Electron update feed at {source.channel_url} is not a mapping")
        version = str(feed.get("version") or "").strip()
        if not version:
            raise SourceUnavailable(f"Electron update feed at {source.channel_url} has no version")

        raw_files = feed.get("files")
        if not isinstance(raw_files, list) or not raw_files:
            path = feed.get("path")
            if isinstance(path, str) and path:
                raw_files = [
                    {"url": path, "sha512": feed.get("sha512"), "size": feed.get("size")}
                ]
            else:
                raise SourceUnavailable(
                    f"Electron update feed at {source.channel_url} lists no files"
                )

        artifacts: list[Artifact] = []
        for entry in raw_files:
            if not isinstance(entry, dict):
                continue
            raw_url = entry.get("url")
            if not isinstance(raw_url, str) or not raw_url.strip():
                continue
            url = absolute_url(source.channel_url, raw_url)
            filename = filename_from_url(url)
            detected = infer_format_from_name(filename)
            if detected is None or detected is not source.format:
                # Electron feeds also list AppImage/snap/pacman artefacts; only
                # the configured DEB/RPM extension may become a candidate.
                continue
            sha512 = entry.get("sha512")
            artifact = make_artifact(
                version=version,
                url=url,
                filename=filename,
                package_format=source.format,
                arch=infer_arch_from_name(filename) or source.default_arch,
                size=parse_size(entry.get("size")),
                sha512=str(sha512) if isinstance(sha512, str) else None,
                source_name=source.name,
                metadata={"electron_feed": source.channel_url},
            )
            if artifact is not None:
                artifacts.append(artifact)

        if not artifacts:
            raise SourceUnavailable(
                f"Electron update feed at {source.channel_url} exposes no matching installer"
            )
        return apply_match_rules(
            ctx.app, source, artifacts, logger=ctx.logger, max_candidates=ctx.max_candidates
        )


register(ElectronAdapter())
