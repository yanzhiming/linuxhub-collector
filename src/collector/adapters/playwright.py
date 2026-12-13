"""Playwright adapter for JavaScript-rendered pages (last resort)."""

from __future__ import annotations

import os

from collector.adapters.base import Adapter, SourceContext, register
from collector.adapters.helpers import apply_match_rules
from collector.adapters.html_extract import HtmlExtractor
from collector.config.schema import PlaywrightSource
from collector.errors import SourceUnavailable
from collector.models import Artifact, SourceKind


class PlaywrightAdapter(Adapter):
    kind = SourceKind.PLAYWRIGHT

    async def render(self, ctx: SourceContext, source: PlaywrightSource) -> str:
        browsers_path = ctx.settings.tools.playwright_browsers_path
        if browsers_path:
            os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(browsers_path))
        try:
            from playwright.async_api import Error as PlaywrightError
            from playwright.async_api import async_playwright
        except ImportError as exc:  # pragma: no cover - dependency is required
            raise SourceUnavailable("Playwright is not installed") from exc

        try:
            async with async_playwright() as playwright:
                browser = await playwright.chromium.launch(
                    headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"]
                )
                try:
                    context = await browser.new_context(
                        user_agent=ctx.settings.http.user_agent,
                        locale="zh-CN",
                    )
                    page = await context.new_page()
                    await page.goto(
                        source.page_url,
                        wait_until=source.wait_until,
                        timeout=source.timeout_ms,
                    )
                    if source.wait_for:
                        await page.wait_for_selector(source.wait_for, timeout=source.timeout_ms)
                    html = await page.content()
                    await context.close()
                finally:
                    await browser.close()
                return html
        except PlaywrightError as exc:
            raise SourceUnavailable(
                f"Playwright could not render {source.page_url}: {exc}"
            ) from exc

    async def fetch(self, ctx: SourceContext, source: PlaywrightSource) -> list[Artifact]:
        html = await self.render(ctx, source)
        extractor = HtmlExtractor(ctx.app, source, ctx.logger)
        artifacts = extractor.extract(html, source.page_url)
        return apply_match_rules(
            ctx.app, source, artifacts, logger=ctx.logger, max_candidates=ctx.max_candidates
        )


register(PlaywrightAdapter())
