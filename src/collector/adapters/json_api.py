"""Generic JSON API adapter driven by JMESPath mappings."""

from __future__ import annotations

import jmespath
from jmespath.exceptions import JMESPathError

from collector.adapters.base import Adapter, SourceContext, register
from collector.adapters.helpers import (
    apply_match_rules,
    infer_arch_from_name,
    infer_format_from_name,
    make_artifact,
    parse_size,
)
from collector.config.schema import JsonApiSource
from collector.errors import SourceError, SourceUnavailable
from collector.models import Artifact, PackageFormat, SourceKind, TargetArch
from collector.util.arch import normalize_arch
from collector.util.urls import absolute_url, expand_headers, filename_from_url


def _search(expression: str | None, data: object) -> object:
    if not expression:
        return None
    try:
        return jmespath.search(expression, data)
    except JMESPathError as exc:
        raise SourceError(f"invalid JMESPath expression {expression!r}: {exc}") from exc


class JsonApiAdapter(Adapter):
    kind = SourceKind.JSON_API

    async def fetch(self, ctx: SourceContext, source: JsonApiSource) -> list[Artifact]:
        payload = await ctx.http.get_json(
            source.url, params=source.params, headers=expand_headers(source.headers)
        )
        mapping = source.mapping
        if source.single or not mapping.items:
            items: list[object] = [payload]
        else:
            selected = _search(mapping.items, payload)
            if selected is None:
                raise SourceUnavailable(f"mapping.items {mapping.items!r} matched nothing")
            if isinstance(selected, dict):
                items = [selected]
            elif isinstance(selected, list):
                items = list(selected)
            else:
                raise SourceError("mapping.items must select an object or a list of objects")

        artifacts: list[Artifact] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            version_value = _search(mapping.version, item)
            if version_value is None and item is not payload:
                version_value = _search(mapping.version, payload)
            if version_value is None:
                continue
            version = str(version_value).strip()
            if source.version_prefix and version.startswith(source.version_prefix):
                version = version[len(source.version_prefix) :]
            if source.version_suffix and version.endswith(source.version_suffix):
                version = version[: -len(source.version_suffix)]

            url_value = _search(mapping.url, item)
            if not isinstance(url_value, str) or not url_value.strip():
                continue
            url = absolute_url(source.url, url_value)

            filename_value = _search(mapping.filename, item) if mapping.filename else None
            filename = str(filename_value) if filename_value else filename_from_url(url)

            arch_value = _search(mapping.arch, item) if mapping.arch else None
            arch: TargetArch | None = None
            if arch_value is not None:
                raw_arch = str(arch_value)
                arch = source.arch_map.get(raw_arch) or normalize_arch(raw_arch)
            arch = arch or source.default_arch or infer_arch_from_name(filename)

            format_value = _search(mapping.format, item) if mapping.format else None
            package_format: PackageFormat | None = None
            if format_value is not None:
                package_format = source.format_map.get(str(format_value))
            package_format = (
                package_format
                or infer_format_from_name(filename)
                or source.default_format
            )
            if package_format is None:
                continue

            sha_value = _search(mapping.sha256, item) if mapping.sha256 else None
            size_value = _search(mapping.size, item) if mapping.size else None

            artifact = make_artifact(
                version=version,
                url=url,
                filename=filename,
                package_format=package_format,
                arch=arch,
                size=parse_size(size_value),
                sha256=str(sha_value) if sha_value else None,
                source_name=source.name,
                metadata={"json_api": True},
            )
            if artifact is not None:
                artifacts.append(artifact)

        return apply_match_rules(
            ctx.app, source, artifacts, logger=ctx.logger, max_candidates=ctx.max_candidates
        )


register(JsonApiAdapter())
