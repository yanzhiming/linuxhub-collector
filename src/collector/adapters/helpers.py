"""Shared candidate inference and filtering for every adapter."""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from urllib.parse import urlsplit

from collector.config.schema import AppRule, MatchRules, SourceRule
from collector.models import Artifact, PackageFormat, TargetArch
from collector.util.arch import format_arch, normalize_arch
from collector.util.hashing import normalize_hex
from collector.util.urls import filename_from_url, sanitize_filename

LOGGER = logging.getLogger(__name__)

_FORMAT_BY_EXTENSION = {".deb": PackageFormat.DEB, ".rpm": PackageFormat.RPM}
_ARCH_TOKEN_RE = re.compile(
    r"(?:^|[._\-\s])(amd64|x86_64|x86-64|x64|arm64|aarch64|noarch|all|any|loongarch64|loong64|riscv64)"
    r"(?:[._\-\s]|$)",
    re.IGNORECASE,
)
_GENERIC_VERSION_RE = re.compile(
    r"(?<![\d.])(\d+(?:\.\d+)+(?:[-~+][0-9A-Za-z][0-9A-Za-z.~+]*)?)"
)
_PRERELEASE_RE = re.compile(
    r"(?i)(?:^|[._~+-])(alpha|beta|rc|pre|preview|dev|snapshot|nightly|canary|insider|unstable)(?:[._~+-]?\d*)"
)
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_SIZE_RE = re.compile(r"(?i)^\s*([0-9]+(?:\.[0-9]+)?)\s*(b|kb|kib|mb|mib|gb|gib)?\s*$")
_SIZE_MULTIPLIERS = {"b": 1, "kb": 1000, "kib": 1024, "mb": 1000**2, "mib": 1024**2, "gb": 1000**3, "gib": 1024**3}


def infer_format_from_name(name: str) -> PackageFormat | None:
    lowered = name.lower().split("?", 1)[0]
    for extension, package_format in _FORMAT_BY_EXTENSION.items():
        if lowered.endswith(extension):
            return package_format
    return None


def infer_arch_from_name(name: str) -> TargetArch | None:
    match = _ARCH_TOKEN_RE.search(name)
    if not match:
        return None
    return normalize_arch(match.group(1))


def infer_version_from_name(name: str) -> str | None:
    match = _GENERIC_VERSION_RE.search(name)
    return match.group(1) if match else None


def is_prerelease(version: str, filename: str = "") -> bool:
    return bool(_PRERELEASE_RE.search(version) or _PRERELEASE_RE.search(filename))


def normalize_sha256(value: str | None) -> str | None:
    if not value:
        return None
    candidate = normalize_hex(value.split(":", 1)[-1] if value.lower().startswith("sha256:") else value)
    return candidate if _SHA256_RE.match(candidate) else None


def parse_size(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    text = str(value).strip().replace(",", "")
    match = _SIZE_RE.match(text)
    if not match:
        return None
    number = float(match.group(1))
    unit = (match.group(2) or "b").lower()
    size = int(number * _SIZE_MULTIPLIERS[unit])
    return size if size > 0 else None


def make_artifact(
    *,
    version: str,
    url: str,
    filename: str | None = None,
    package_format: PackageFormat | None = None,
    arch: TargetArch | None = None,
    size: int | None = None,
    sha256: str | None = None,
    sha512: str | None = None,
    source_name: str = "",
    prerelease: bool = False,
    metadata: dict[str, object] | None = None,
) -> Artifact | None:
    """Build an artifact, inferring format/arch from the filename when possible."""
    clean_url = url.strip()
    if not clean_url or not clean_url.startswith(("http://", "https://")):
        return None
    try:
        name = sanitize_filename(filename) if filename else filename_from_url(clean_url)
    except Exception:
        return None
    resolved_format = package_format or infer_format_from_name(name) or infer_format_from_name(
        urlsplit(clean_url).path
    )
    if resolved_format is None:
        return None
    resolved_arch = arch or infer_arch_from_name(name)
    return Artifact(
        version=version.strip(),
        url=clean_url,
        filename=name,
        package_format=resolved_format,
        arch=resolved_arch,
        size=size,
        sha256=normalize_sha256(sha256),
        sha512=normalize_hex(sha512) if sha512 else None,
        source_name=source_name,
        prerelease=prerelease,
        metadata=metadata or {},
    )


def _match_filters(
    candidate: Artifact,
    *,
    app: AppRule,
    match: MatchRules,
    logger: logging.Logger,
) -> str | None:
    if not candidate.version:
        return "missing version"
    if candidate.package_format not in app.formats:
        return f"format {candidate.package_format} not enabled for app"
    if match.formats and candidate.package_format not in match.formats:
        return f"format {candidate.package_format} excluded by source match"
    allowed_archs = set(app.architectures)
    if candidate.arch is not None and candidate.arch not in allowed_archs:
        return f"arch {candidate.arch} not enabled for app"
    if match.architectures and candidate.arch is not None and candidate.arch not in match.architectures:
        return f"arch {candidate.arch} excluded by source match"

    filename_pattern = match.filename_pattern()
    if filename_pattern and not filename_pattern.search(candidate.filename):
        return "filename does not match source pattern"
    exclude_pattern = match.exclude_pattern()
    if exclude_pattern and exclude_pattern.search(candidate.filename):
        return "filename excluded by source pattern"
    url_pattern = match.url_pattern_compiled()
    if url_pattern and not url_pattern.search(candidate.url):
        return "url excluded by source pattern"

    policy = app.release
    if policy.is_ignored(candidate.version):
        return "version ignored by policy"
    if not policy.allow_prerelease and (
        candidate.prerelease or (match.exclude_prerelease and is_prerelease(candidate.version, candidate.filename))
    ):
        return "pre-release version excluded"
    try:
        normalized = policy.normalize_version(candidate.version)
    except ValueError as exc:
        logger.debug("candidate version rejected: %s", exc)
        return "version does not match release.normalize"
    if normalized != candidate.version:
        candidate = candidate.with_fields(version=normalized)
    try:
        app.comparator_for(candidate.package_format).compare(candidate.version, candidate.version)
    except ValueError:
        return "invalid version for package format"
    return None


def apply_match_rules(
    app: AppRule,
    source: SourceRule,
    candidates: Iterable[Artifact],
    *,
    logger: logging.Logger | None = None,
    max_candidates: int | None = None,
) -> list[Artifact]:
    """Normalise, filter and de-duplicate candidates from one source."""
    log = logger or LOGGER
    limit = max_candidates or app.limits.max_artifacts
    accepted: list[Artifact] = []
    seen: dict[str, Artifact] = {}
    for candidate in candidates:
        reason = _match_filters(candidate, app=app, match=source.match, logger=log) if candidate.version else "missing version"
        if reason:
            log.debug(
                "candidate rejected",
                extra={"context": {"reason": reason, "url": candidate.url, "file": candidate.filename}},
            )
            continue
        # Normalisation must be reflected in the kept artifact.
        try:
            candidate = candidate.with_fields(version=app.release.normalize_version(candidate.version))
        except ValueError:
            continue
        existing = seen.get(candidate.url)
        if existing is not None:
            if existing.sha256 is None and candidate.sha256 is not None:
                seen[candidate.url] = candidate
            continue
        seen[candidate.url] = candidate
        accepted.append(candidate)
        if len(accepted) >= limit:
            log.warning("candidate limit %s reached for source %s", limit, source.name)
            break
    return accepted


def native_arch(arch: TargetArch, package_format: PackageFormat) -> str:
    return format_arch(arch, package_format)
