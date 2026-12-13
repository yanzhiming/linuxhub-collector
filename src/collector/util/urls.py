"""URL, filename and template helpers shared by adapters."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

from collector.errors import SourceError

_ENV_TEMPLATE_RE = re.compile(r"\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}")
_TEMPLATE_RE = re.compile(r"\{([a-z][a-z0-9_]*)\}")
_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._+~@-]")
_MAX_FILENAME_LENGTH = 200


def absolute_url(base: str, candidate: str) -> str:
    return urljoin(base, candidate.strip())


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def scheme_of(url: str) -> str:
    return urlsplit(url).scheme.lower()


def filename_from_url(url: str) -> str:
    path = urlsplit(url).path
    name = unquote(Path(path).name)
    if not name:
        raise SourceError(f"cannot derive a filename from URL {redact_url(url)}")
    return sanitize_filename(name)


def sanitize_filename(name: str) -> str:
    """Keep only a safe basename, never allowing directory traversal."""
    base = Path(unquote(name)).name.strip().replace("\x00", "")
    cleaned = _UNSAFE_FILENAME_RE.sub("_", base)
    cleaned = cleaned.lstrip(".") or "package"
    if len(cleaned) > _MAX_FILENAME_LENGTH:
        stem, dot, suffix = cleaned.rpartition(".")
        if dot and len(suffix) <= 10:
            cleaned = stem[: _MAX_FILENAME_LENGTH - len(suffix) - 1] + "." + suffix
        else:
            cleaned = cleaned[:_MAX_FILENAME_LENGTH]
    return cleaned


def redact_url(url: str) -> str:
    parts = urlsplit(url)
    netloc = parts.hostname or ""
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    query = "&".join(
        f"{key}=***" if re.search(r"(?i)(token|key|secret|signature|auth|password)", key) else f"{key}={value}"
        for key, value in (
            item.split("=", 1) if "=" in item else (item, "")
            for item in parts.query.split("&")
            if item
        )
    )
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def expand_env(value: str, *, required: bool = False) -> str:
    """Expand ``${ENV:NAME}`` placeholders from the process environment."""

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        resolved = os.environ.get(name)
        if resolved is None:
            if required:
                raise SourceError(
                    f"required environment variable {name} is not set",
                    variable=name,
                )
            return ""
        return resolved

    return _ENV_TEMPLATE_RE.sub(_replace, value)


def expand_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {key: expand_env(value, required=True) for key, value in headers.items()}


def render_template(template: str, values: Mapping[str, str]) -> str:
    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in values:
            return match.group(0)
        return values[key]

    return _TEMPLATE_RE.sub(_replace, template)


def template_keys(template: str) -> set[str]:
    return {match.group(1) for match in _TEMPLATE_RE.finditer(template)}
