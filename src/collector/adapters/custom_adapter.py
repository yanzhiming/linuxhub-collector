"""Adapter for allow-listed, reviewed custom collectors."""

from __future__ import annotations

from collector.adapters.base import Adapter, SourceContext, register
from collector.adapters.custom.registry import get_collector
from collector.adapters.helpers import apply_match_rules
from collector.config.schema import CustomSource
from collector.errors import SourceError
from collector.models import Artifact, SourceKind


class CustomAdapter(Adapter):
    kind = SourceKind.CUSTOM

    async def fetch(self, ctx: SourceContext, source: CustomSource) -> list[Artifact]:
        fetcher = get_collector(source.collector)
        produced = await fetcher(ctx, source)
        if not isinstance(produced, list) or not all(isinstance(item, Artifact) for item in produced):
            raise SourceError(
                f"custom collector {source.collector!r} must return a list of Artifact objects"
            )
        return apply_match_rules(
            ctx.app, source, produced, logger=ctx.logger, max_candidates=ctx.max_candidates
        )


register(CustomAdapter())
