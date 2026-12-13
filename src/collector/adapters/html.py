"""HTML CSS/regex adapter."""

from __future__ import annotations

from collector.adapters.base import Adapter, SourceContext, register
from collector.adapters.helpers import apply_match_rules
from collector.adapters.html_extract import HtmlExtractor
from collector.config.schema import HtmlSource
from collector.models import Artifact, SourceKind


class HtmlAdapter(Adapter):
    kind = SourceKind.HTML

    async def fetch(self, ctx: SourceContext, source: HtmlSource) -> list[Artifact]:
        html = await ctx.http.get_text(
            source.page_url, max_bytes=ctx.settings.http.max_html_bytes
        )
        extractor = HtmlExtractor(ctx.app, source, ctx.logger)
        artifacts = extractor.extract(html, source.page_url)
        return apply_match_rules(
            ctx.app, source, artifacts, logger=ctx.logger, max_candidates=ctx.max_candidates
        )


register(HtmlAdapter())
