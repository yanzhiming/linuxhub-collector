"""HTML candidate extraction shared by the HTML and Playwright adapters."""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING

from bs4 import BeautifulSoup

from collector.adapters.helpers import (
    infer_arch_from_name,
    infer_format_from_name,
    infer_version_from_name,
    make_artifact,
    normalize_sha256,
    parse_size,
)
from collector.config.schema import AppRule, HtmlSelectors, MatchRules
from collector.errors import SourceError
from collector.models import Artifact, PackageFormat, TargetArch
from collector.util.arch import normalize_arch
from collector.util.urls import absolute_url, filename_from_url, sanitize_filename

if TYPE_CHECKING:
    from collector.config.schema import HtmlSource, PlaywrightSource

_SHA256_IN_TEXT = re.compile(r"([a-fA-F0-9]{64})")
_VERSION_START = re.compile(r"^[vV]?\d")


def _text(row: object, selector: str | None) -> str | None:
    if not selector:
        return None
    try:
        element = row.select_one(selector)  # type: ignore[attr-defined]
    except Exception as exc:  # SoupSieve raises SelectorSyntaxError
        raise SourceError(f"invalid CSS selector {selector!r}: {exc}") from exc
    if element is None:
        return None
    value = element.get_text(" ", strip=True)
    return value or None


def _clean_version(value: str | None) -> str | None:
    if not value:
        return None
    text = value.strip()
    if _VERSION_START.match(text):
        return text
    return infer_version_from_name(text)


class HtmlExtractor:
    def __init__(
        self,
        app: AppRule,
        source: HtmlSource | PlaywrightSource,
        logger: logging.Logger,
    ) -> None:
        self._app = app
        self._source = source
        self._selectors: HtmlSelectors = source.selectors
        self._match: MatchRules = source.match
        self._logger = logger

    def extract(self, html: str, page_url: str) -> list[Artifact]:
        soup = BeautifulSoup(html, "lxml")
        try:
            rows = soup.select(self._selectors.item)
        except Exception as exc:
            raise SourceError(f"invalid item selector {self._selectors.item!r}: {exc}") from exc
        page_text = soup.get_text(" ", strip=True)
        artifacts: list[Artifact] = []
        for row in rows:
            row_text = row.get_text(" ", strip=True)
            if self._selectors.row_filter and not re.search(
                self._selectors.row_filter, row_text
            ):
                continue

            anchor = None
            if self._selectors.link:
                try:
                    anchor = row.select_one(self._selectors.link)
                except Exception as exc:
                    raise SourceError(
                        f"invalid link selector {self._selectors.link!r}: {exc}"
                    ) from exc
            elif row.name == "a":
                anchor = row
            if anchor is None:
                continue
            href = anchor.get(self._selectors.link_attribute)
            if not href:
                continue
            url = absolute_url(page_url, str(href))

            filename_raw = _text(row, self._selectors.filename)
            try:
                filename = sanitize_filename(filename_raw) if filename_raw else filename_from_url(url)
            except SourceError:
                continue

            version = _clean_version(_text(row, self._selectors.version))
            if not version and self._selectors.version_regex:
                match = re.search(self._selectors.version_regex, row_text)
                if match:
                    version = match.group(1).strip()
            if not version and self._selectors.page_version_regex:
                match = re.search(self._selectors.page_version_regex, page_text)
                if match:
                    version = match.group(1).strip()
            if not version:
                pattern = self._match.version_pattern()
                if pattern:
                    match = pattern.search(filename)
                    if match:
                        version = match.group(1).strip()
            if not version:
                version = infer_version_from_name(filename)
            if not version:
                self._logger.debug("HTML row skipped: no version could be determined")
                continue

            arch_value = _text(row, self._selectors.arch)
            arch: TargetArch | None = None
            if arch_value:
                arch = self._source.arch_map.get(arch_value) or normalize_arch(arch_value)
            arch = arch or infer_arch_from_name(filename) or self._source.default_arch

            format_value = _text(row, self._selectors.format)
            package_format: PackageFormat | None = None
            if format_value:
                lowered = format_value.strip().lower()
                if lowered in {"deb", "rpm"}:
                    package_format = PackageFormat(lowered)
            package_format = package_format or infer_format_from_name(filename) or self._source.default_format
            if package_format is None:
                self._logger.debug("HTML row skipped: package format is unknown")
                continue

            sha_text = _text(row, self._selectors.sha256)
            sha256 = None
            if sha_text:
                match = _SHA256_IN_TEXT.search(sha_text)
                sha256 = normalize_sha256(match.group(1) if match else None)

            artifact = make_artifact(
                version=version,
                url=url,
                filename=filename,
                package_format=package_format,
                arch=arch,
                size=parse_size(_text(row, self._selectors.size)),
                sha256=sha256,
                source_name=self._source.name,
                metadata={"html_page": page_url},
            )
            if artifact is not None:
                artifacts.append(artifact)
        if not rows:
            raise SourceError(f"item selector {self._selectors.item!r} matched no elements")
        return artifacts
