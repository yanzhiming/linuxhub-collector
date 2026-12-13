"""Fixed / templated direct download link adapter."""

from __future__ import annotations

import re

import jmespath

from collector.adapters.base import Adapter, SourceContext, register
from collector.adapters.helpers import (
    apply_match_rules,
    infer_arch_from_name,
    infer_version_from_name,
    make_artifact,
)
from collector.config.schema import DirectSource
from collector.errors import SourceError, SourceUnavailable
from collector.models import Artifact, SourceKind
from collector.util.urls import (
    expand_headers,
    filename_from_url,
    render_template,
)


class DirectAdapter(Adapter):
    kind = SourceKind.DIRECT

    async def _resolve_version(self, ctx: SourceContext, source: DirectSource) -> str:
        if source.version_url:
            if source.version_jmespath:
                payload = await ctx.http.get_json(
                    source.version_url, headers=expand_headers(source.headers)
                )
                try:
                    value = jmespath.search(source.version_jmespath, payload)
                except jmespath.exceptions.JMESPathError as exc:
                    raise SourceError(f"invalid version_jmespath: {exc}") from exc
                if value is None:
                    raise SourceUnavailable(
                        f"version_jmespath {source.version_jmespath!r} matched nothing"
                    )
                return str(value).strip()
            text = await ctx.http.get_text(source.version_url, headers=expand_headers(source.headers))
            assert source.version_regex is not None  # validated by schema
            match = re.search(source.version_regex, text)
            if not match:
                raise SourceUnavailable(
                    f"version_regex did not match the response of {source.version_url}"
                )
            return match.group(1).strip()

        if ctx.app.release.pin_version:
            return ctx.app.release.pin_version

        candidates: list[str] = []
        if source.url:
            candidates.append(filename_from_url(source.url))
        if source.filename_template:
            candidates.append(source.filename_template)
        pattern = source.match.version_pattern()
        for name in candidates:
            if pattern:
                match = pattern.search(name)
                if match:
                    return match.group(1).strip()
            inferred = infer_version_from_name(name)
            if inferred:
                return inferred
        raise SourceError(
            "cannot determine the version for a direct source; configure version_url or "
            "match.version_from_filename"
        )

    async def fetch(self, ctx: SourceContext, source: DirectSource) -> list[Artifact]:
        version = await self._resolve_version(ctx, source)
        values = {"version": version}
        url = render_template(source.url_template, values) if source.url_template else source.url
        if not url:
            raise SourceError("direct source has neither url nor url_template")
        filename = (
            render_template(source.filename_template, {**values, "url": url})
            if source.filename_template
            else filename_from_url(url)
        )

        sha256: str | None = None
        if source.sha256_url_template:
            sha_url = render_template(
                source.sha256_url_template,
                {**values, "url": url, "filename": filename},
            )
            text = await ctx.http.get_text(sha_url, headers=expand_headers(source.headers))
            match = re.search(source.sha256_regex, text)
            if not match:
                raise SourceError(
                    f"checksum file {sha_url} did not expose a digest matching sha256_regex"
                )
            sha256 = match.group(1)

        artifact = make_artifact(
            version=version,
            url=url,
            filename=filename,
            package_format=source.format,
            arch=source.arch or infer_arch_from_name(filename),
            sha256=sha256,
            source_name=source.name,
            metadata={"direct": True},
        )
        if artifact is None:
            raise SourceError(
                f"direct source produced no usable artifact for {filename!r}; "
                "set format/arch explicitly or check the filename"
            )
        candidates = [artifact]
        return apply_match_rules(
            ctx.app, source, candidates, logger=ctx.logger, max_candidates=ctx.max_candidates
        )


register(DirectAdapter())
