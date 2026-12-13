"""YAML rule schema for software collection.

Every application lives in its own YAML file validated by Pydantic.  Adding a
normal application must never require a Python change; only reviewed, special
cases use the ``custom`` adapter with an allow-listed collector name.
"""

from __future__ import annotations

import re
from datetime import date
from enum import StrEnum
from typing import Annotated, Any, Literal, TypeAlias

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from collector.models import (
    DistributionMode,
    LicenseType,
    PackageFormat,
    SourceKind,
    TargetArch,
    VersionScheme,
)
from collector.util.time import parse_duration
from collector.util.versioning import VersionComparator, validate_version

APP_ID_PATTERN = r"^[a-z0-9][a-z0-9._-]{1,63}$"
SOURCE_NAME_PATTERN = r"^[a-z0-9][a-z0-9_-]{0,63}$"


class Category(StrEnum):
    AUDIO_VIDEO = "audio_video"
    BROWSER = "browser"
    COMMUNICATION = "communication"
    DEVELOPMENT = "development"
    EDUCATION = "education"
    GAMES = "games"
    GRAPHICS = "graphics"
    OFFICE = "office"
    PRODUCTIVITY = "productivity"
    SECURITY = "security"
    SYSTEM = "system"
    UTILITIES = "utilities"
    OTHER = "other"


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _compile(pattern: str, *, field: str, required_group: bool = False) -> re.Pattern[str]:
    if not pattern:
        raise ValueError(f"{field} must not be empty")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"{field} is not a valid regular expression: {exc}") from exc
    if required_group and compiled.groups < 1:
        raise ValueError(f"{field} must contain at least one capture group")
    return compiled


def _validate_http_url(value: str, *, field: str, allow_template: bool = False) -> str:
    if not value.startswith(("http://", "https://")):
        raise ValueError(f"{field} must be an absolute http(s) URL")
    if any(char.isspace() for char in value):
        raise ValueError(f"{field} must not contain whitespace")
    if not allow_template and "{" in value:
        raise ValueError(f"{field} must not contain URL templates")
    return value


class Developer(_Frozen):
    name: str = Field(min_length=1, max_length=120)
    url: str | None = None

    @field_validator("url")
    @classmethod
    def _check_url(cls, value: str | None) -> str | None:
        return _validate_http_url(value, field="developer.url") if value else None


class License(_Frozen):
    type: LicenseType
    spdx: str | None = Field(default=None, max_length=64)
    url: str | None = None

    @field_validator("url")
    @classmethod
    def _check_url(cls, value: str | None) -> str | None:
        return _validate_http_url(value, field="license.url") if value else None


class Redistribution(_Frozen):
    """Explicit evidence that LinuxHub may redistribute the vendor binaries."""

    allowed: bool = False
    basis: str | None = Field(default=None, max_length=500)
    evidence_url: str | None = None
    reviewed_by: str | None = Field(default=None, max_length=120)
    reviewed_at: date | None = None
    restrictions: tuple[str, ...] = ()

    @field_validator("evidence_url")
    @classmethod
    def _check_url(cls, value: str | None) -> str | None:
        return _validate_http_url(value, field="redistribution.evidence_url") if value else None

    @model_validator(mode="after")
    def _require_evidence(self) -> Redistribution:
        if self.allowed and not self.basis:
            raise ValueError("redistribution.basis is required when redistribution.allowed is true")
        return self


class MatchRules(_Frozen):
    """Candidate filtering applied uniformly to every adapter."""

    filename: str | None = None
    exclude_filename: str | None = None
    url_pattern: str | None = None
    formats: tuple[PackageFormat, ...] | None = None
    architectures: tuple[TargetArch, ...] | None = None
    version_from_filename: str | None = None
    exclude_prerelease: bool = True
    case_sensitive: bool = False

    @field_validator("filename", "exclude_filename", "url_pattern", "version_from_filename")
    @classmethod
    def _check_regex(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        _compile(value, field=f"match.{info.field_name}")
        return value

    def filename_pattern(self) -> re.Pattern[str] | None:
        if not self.filename:
            return None
        return re.compile(self.filename, 0 if self.case_sensitive else re.IGNORECASE)

    def exclude_pattern(self) -> re.Pattern[str] | None:
        if not self.exclude_filename:
            return None
        return re.compile(self.exclude_filename, 0 if self.case_sensitive else re.IGNORECASE)

    def url_pattern_compiled(self) -> re.Pattern[str] | None:
        if not self.url_pattern:
            return None
        return re.compile(self.url_pattern, 0 if self.case_sensitive else re.IGNORECASE)

    def version_pattern(self) -> re.Pattern[str] | None:
        if not self.version_from_filename:
            return None
        return re.compile(self.version_from_filename)


class VersionPolicy(_Frozen):
    channel: str = Field(default="stable", max_length=32)
    allow_prerelease: bool = False
    allow_downgrade: bool = False
    pin_version: str | None = None
    normalize: str | None = None
    ignore: tuple[str, ...] = ()
    min_version: str | None = None
    max_version: str | None = None
    review_domain_change: bool | None = None

    @field_validator("normalize")
    @classmethod
    def _check_normalize(cls, value: str | None) -> str | None:
        if value:
            _compile(value, field="release.normalize", required_group=True)
        return value

    @field_validator("ignore")
    @classmethod
    def _check_ignore(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for pattern in values:
            _compile(pattern, field="release.ignore")
        return values

    def normalize_version(self, raw: str) -> str:
        if not self.normalize:
            return raw.strip()
        match = re.search(self.normalize, raw)
        if not match:
            raise ValueError(f"version {raw!r} does not match release.normalize")
        return match.group(1).strip()

    def is_ignored(self, version: str) -> bool:
        return any(re.search(pattern, version) for pattern in self.ignore)


class Limits(_Frozen):
    max_download_bytes: int | None = Field(default=None, gt=0)
    max_artifacts: int = Field(default=20, ge=1, le=200)


def _validate_arch_tuple(values: tuple[TargetArch, ...], *, field: str) -> tuple[TargetArch, ...]:
    if not values:
        raise ValueError(f"{field} must not be empty")
    if len(set(values)) != len(values):
        raise ValueError(f"{field} must not contain duplicates")
    return values


class SourceBase(_Frozen):
    name: str = Field(pattern=SOURCE_NAME_PATTERN)
    kind: SourceKind
    priority: int = Field(default=100, ge=0, le=10000)
    enabled: bool = True
    allow_domains: tuple[str, ...] = ()
    headers: dict[str, str] = Field(default_factory=dict)
    match: MatchRules = MatchRules()

    @field_validator("allow_domains")
    @classmethod
    def _check_domains(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for domain in values:
            if not domain or "/" in domain or " " in domain:
                raise ValueError(f"invalid allowed domain {domain!r}")
        return values

    @field_validator("headers")
    @classmethod
    def _check_headers(cls, values: dict[str, str]) -> dict[str, str]:
        for key, value in values.items():
            if any(char in key for char in "\r\n:"):
                raise ValueError(f"invalid header name {key!r}")
            if any(char in value for char in "\r\n"):
                raise ValueError(f"header {key!r} must not contain newlines")
        return values


class GithubReleaseSource(SourceBase):
    kind: Literal[SourceKind.GITHUB_RELEASE] = SourceKind.GITHUB_RELEASE
    repo: str = Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    api_base: str = "https://api.github.com"
    token_env: str | None = "LINUXHUB_GITHUB_TOKEN"
    include_drafts: bool = False
    max_pages: int = Field(default=2, ge=1, le=10)
    tag_strip_prefix: str | None = "v"
    include_prerelease: bool = False

    @field_validator("api_base")
    @classmethod
    def _check_api(cls, value: str) -> str:
        return _validate_http_url(value, field="api_base")


class GitlabReleaseSource(SourceBase):
    kind: Literal[SourceKind.GITLAB_RELEASE] = SourceKind.GITLAB_RELEASE
    host: str = "https://gitlab.com"
    project: str = Field(min_length=1)
    token_env: str | None = "LINUXHUB_GITLAB_TOKEN"
    tag_strip_prefix: str | None = "v"
    include_upcoming: bool = False

    @field_validator("host")
    @classmethod
    def _check_host(cls, value: str) -> str:
        return _validate_http_url(value, field="host")


class DirectSource(SourceBase):
    kind: Literal[SourceKind.DIRECT] = SourceKind.DIRECT
    url: str | None = None
    version_url: str | None = None
    version_regex: str | None = None
    version_jmespath: str | None = None
    url_template: str | None = None
    filename_template: str | None = None
    sha256_url_template: str | None = None
    sha256_regex: str = r"\b([a-fA-F0-9]{64})\b"
    format: PackageFormat | None = None
    arch: TargetArch | None = None

    @field_validator("url", "version_url", "url_template", "sha256_url_template")
    @classmethod
    def _check_urls(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        return _validate_http_url(value, field=f"direct.{info.field_name}", allow_template=True)

    @field_validator("version_regex", "sha256_regex")
    @classmethod
    def _check_regex(cls, value: str | None, info: Any) -> str | None:
        if value:
            _compile(value, field=f"direct.{info.field_name}", required_group=True)
        return value

    @model_validator(mode="after")
    def _check_source(self) -> DirectSource:
        if not self.url and not self.url_template:
            raise ValueError("direct source requires either url or url_template")
        if self.url_template and "{version}" not in self.url_template:
            raise ValueError("direct.url_template must contain {version}")
        if self.version_url and not (self.version_regex or self.version_jmespath):
            raise ValueError("direct.version_url requires version_regex or version_jmespath")
        if (self.version_regex or self.version_jmespath) and not self.version_url:
            raise ValueError("direct version detection requires version_url")
        return self


class JsonApiMapping(_Frozen):
    version: str = "version"
    items: str | None = None
    url: str = "url"
    filename: str | None = None
    sha256: str | None = None
    size: str | None = None
    arch: str | None = None
    format: str | None = None


class JsonApiSource(SourceBase):
    kind: Literal[SourceKind.JSON_API] = SourceKind.JSON_API
    url: str
    params: dict[str, str] = Field(default_factory=dict)
    mapping: JsonApiMapping = JsonApiMapping()
    arch_map: dict[str, TargetArch] = Field(default_factory=dict)
    format_map: dict[str, PackageFormat] = Field(default_factory=dict)
    default_format: PackageFormat | None = None
    default_arch: TargetArch | None = None
    version_prefix: str | None = None
    version_suffix: str | None = None
    single: bool = False

    @field_validator("url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        return _validate_http_url(value, field="json_api.url")


class AptRepoSource(SourceBase):
    kind: Literal[SourceKind.APT_REPO] = SourceKind.APT_REPO
    base_url: str
    dist: str = ""
    components: tuple[str, ...] = ()
    package: str = Field(min_length=1)
    source_archs: tuple[TargetArch, ...] | None = None
    include_arch_all: bool = True
    flat: bool = False
    require_signature: bool | None = None
    keyring: str | None = None

    @field_validator("base_url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        return _validate_http_url(value, field="apt_repo.base_url")

    @model_validator(mode="after")
    def _check_layout(self) -> AptRepoSource:
        if not self.flat and not self.dist:
            raise ValueError("apt_repo.dist is required unless flat is true")
        if self.flat and self.components:
            raise ValueError("apt_repo.components must be empty for flat repositories")
        return self


class RpmRepoSource(SourceBase):
    kind: Literal[SourceKind.RPM_REPO] = SourceKind.RPM_REPO
    base_url: str
    mode: Literal["repomd", "directory"] = "repomd"
    package: str = Field(min_length=1)
    repomd_path: str = "repodata/repomd.xml"
    index_url: str | None = None
    source_archs: tuple[TargetArch, ...] | None = None

    @field_validator("base_url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        return _validate_http_url(value, field="rpm_repo.base_url")

    @field_validator("index_url")
    @classmethod
    def _check_index(cls, value: str | None) -> str | None:
        return _validate_http_url(value, field="rpm_repo.index_url") if value else None


class ElectronSource(SourceBase):
    kind: Literal[SourceKind.ELECTRON] = SourceKind.ELECTRON
    channel_url: str
    format: PackageFormat
    default_arch: TargetArch | None = None
    verify_sha512: bool = True

    @field_validator("channel_url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        return _validate_http_url(value, field="electron.channel_url")


class HtmlSelectors(_Frozen):
    item: str = Field(min_length=1)
    version: str | None = None
    link: str | None = "a"
    link_attribute: str = "href"
    filename: str | None = None
    sha256: str | None = None
    size: str | None = None
    arch: str | None = None
    format: str | None = None
    version_regex: str | None = None
    row_filter: str | None = None
    page_version_regex: str | None = None

    @field_validator("version_regex", "row_filter", "page_version_regex")
    @classmethod
    def _check_regex(cls, value: str | None, info: Any) -> str | None:
        if value:
            _compile(value, field=f"selectors.{info.field_name}", required_group=True)
        return value


class HtmlSource(SourceBase):
    kind: Literal[SourceKind.HTML] = SourceKind.HTML
    page_url: str
    selectors: HtmlSelectors
    default_format: PackageFormat | None = None
    default_arch: TargetArch | None = None
    arch_map: dict[str, TargetArch] = Field(default_factory=dict)

    @field_validator("page_url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        return _validate_http_url(value, field="html.page_url")


class PlaywrightSource(SourceBase):
    kind: Literal[SourceKind.PLAYWRIGHT] = SourceKind.PLAYWRIGHT
    page_url: str
    selectors: HtmlSelectors
    wait_for: str | None = None
    wait_until: Literal["load", "domcontentloaded", "networkidle"] = "domcontentloaded"
    timeout_ms: int = Field(default=30000, ge=1000, le=180000)
    default_format: PackageFormat | None = None
    default_arch: TargetArch | None = None
    arch_map: dict[str, TargetArch] = Field(default_factory=dict)

    @field_validator("page_url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        return _validate_http_url(value, field="playwright.page_url")


class NvcheckerSource(SourceBase):
    """Version detection delegated to nvchecker; download URL from a template."""

    kind: Literal[SourceKind.NVCHECKER] = SourceKind.NVCHECKER
    source_type: str = Field(pattern=r"^[a-z_]+$")
    settings: dict[str, str | int | bool] = Field(default_factory=dict)
    url_template: str
    filename_template: str | None = None
    format: PackageFormat
    default_arch: TargetArch | None = None

    @field_validator("url_template")
    @classmethod
    def _check_template(cls, value: str) -> str:
        _validate_http_url(value, field="nvchecker.url_template", allow_template=True)
        if "{version}" not in value:
            raise ValueError("nvchecker.url_template must contain {version}")
        return value


class CustomSource(SourceBase):
    """Only reviewed collectors registered in code may be referenced."""

    kind: Literal[SourceKind.CUSTOM] = SourceKind.CUSTOM
    collector: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")
    options: dict[str, Any] = Field(default_factory=dict)


SourceRule: TypeAlias = Annotated[
    GithubReleaseSource
    | GitlabReleaseSource
    | DirectSource
    | JsonApiSource
    | AptRepoSource
    | RpmRepoSource
    | ElectronSource
    | HtmlSource
    | PlaywrightSource
    | NvcheckerSource
    | CustomSource,
    Field(discriminator="kind"),
]


class AppRule(_Frozen):
    schema_version: Literal[1] = 1
    id: str = Field(pattern=APP_ID_PATTERN)
    name: str = Field(min_length=1, max_length=120)
    name_en: str | None = Field(default=None, max_length=160)
    website: str
    category: Category = Category.OTHER
    developer: Developer
    license: License
    distribution: DistributionMode
    redistribution: Redistribution = Redistribution()
    formats: tuple[PackageFormat, ...]
    architectures: tuple[TargetArch, ...] = (TargetArch.X86_64, TargetArch.AARCH64, TargetArch.ALL)
    check_interval: str = "6h"
    version_scheme: Literal["auto", "dpkg", "rpm"] = "auto"
    sources: tuple[SourceRule, ...]
    fallback_sources: tuple[SourceRule, ...] = ()
    release: VersionPolicy = VersionPolicy()
    limits: Limits = Limits()
    allow_domains: tuple[str, ...] = ()
    maintainer: str | None = Field(default=None, max_length=120)
    last_reviewed: date | None = None
    notes: str | None = Field(default=None, max_length=4000)

    @field_validator("website")
    @classmethod
    def _check_website(cls, value: str) -> str:
        return _validate_http_url(value, field="website")

    @field_validator("formats")
    @classmethod
    def _check_formats(cls, values: tuple[PackageFormat, ...]) -> tuple[PackageFormat, ...]:
        if not values:
            raise ValueError("formats must not be empty")
        if len(set(values)) != len(values):
            raise ValueError("formats must not contain duplicates")
        return values

    @field_validator("architectures")
    @classmethod
    def _check_architectures(cls, values: tuple[TargetArch, ...]) -> tuple[TargetArch, ...]:
        return _validate_arch_tuple(values, field="architectures")

    @field_validator("check_interval")
    @classmethod
    def _check_interval(cls, value: str) -> str:
        parse_duration(value)
        return value

    @field_validator("allow_domains")
    @classmethod
    def _check_domains(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for domain in values:
            if not domain or "/" in domain or " " in domain:
                raise ValueError(f"invalid allowed domain {domain!r}")
        return values

    @model_validator(mode="after")
    def _validate_policy(self) -> AppRule:
        names: list[str] = []
        for collection in (self.sources, self.fallback_sources):
            for source in collection:
                if source.name in names:
                    raise ValueError(f"duplicate source name {source.name!r}")
                names.append(source.name)
        if not any(source.enabled for source in self.sources):
            raise ValueError("at least one enabled source is required")

        if self.distribution is DistributionMode.MIRROR:
            if not self.redistribution.allowed:
                raise ValueError(
                    "distribution=mirror requires redistribution.allowed=true with documented evidence"
                )
            if not self.redistribution.basis:
                raise ValueError("distribution=mirror requires redistribution.basis")
            if self.license.type is not LicenseType.OPEN_SOURCE:
                if not self.redistribution.evidence_url:
                    raise ValueError(
                        "mirroring a non-open-source package requires redistribution.evidence_url"
                    )
                if not self.redistribution.reviewed_by or not self.redistribution.reviewed_at:
                    raise ValueError(
                        "mirroring a non-open-source package requires reviewed_by and reviewed_at"
                    )

        if self.release.pin_version:
            for package_format in self.formats:
                validate_version(self.release.pin_version, self.scheme_for(package_format))
        if self.release.min_version:
            for package_format in self.formats:
                validate_version(self.release.min_version, self.scheme_for(package_format))
        if self.release.max_version:
            for package_format in self.formats:
                validate_version(self.release.max_version, self.scheme_for(package_format))
        return self

    def scheme_for(self, package_format: PackageFormat) -> VersionScheme:
        if self.version_scheme == "dpkg":
            return VersionScheme.DPKG
        if self.version_scheme == "rpm":
            return VersionScheme.RPM
        return VersionScheme.DPKG if package_format is PackageFormat.DEB else VersionScheme.RPM

    def comparator_for(self, package_format: PackageFormat) -> VersionComparator:
        return VersionComparator(self.scheme_for(package_format))

    def ordered_sources(self) -> tuple[SourceRule, ...]:
        """Primary sources (priority order) followed by fallbacks."""
        primary = sorted((source for source in self.sources if source.enabled), key=lambda s: s.priority)
        fallback = sorted((source for source in self.fallback_sources if source.enabled), key=lambda s: s.priority)
        return (*primary, *fallback)

    def source_by_name(self, name: str) -> SourceRule | None:
        for source in (*self.sources, *self.fallback_sources):
            if source.name == name:
                return source
        return None

    def allowed_domains(self) -> tuple[str, ...]:
        domains = list(self.allow_domains)
        for source in (*self.sources, *self.fallback_sources):
            domains.extend(source.allow_domains)
        return tuple(dict.fromkeys(domains))

    @property
    def check_interval_seconds(self) -> int:
        return int(parse_duration(self.check_interval).total_seconds())

    @property
    def domain_change_review_required(self) -> bool:
        return self.release.review_domain_change is not False
