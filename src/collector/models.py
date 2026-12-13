"""Licence / distribution enums and structured artifact models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Mapping


class PackageFormat(StrEnum):
    DEB = "deb"
    RPM = "rpm"

    @property
    def extension(self) -> str:
        return f".{self.value}"


class TargetArch(StrEnum):
    X86_64 = "x86_64"
    AARCH64 = "aarch64"
    ALL = "all"
    LOONGARCH64 = "loongarch64"
    RISCV64 = "riscv64"


class DistributionMode(StrEnum):
    """How LinuxHub is allowed to deliver an application."""

    MIRROR = "mirror"
    UPSTREAM = "upstream"
    EXTERNAL_REPO = "external_repo"
    MANUAL = "manual"


class VersionScheme(StrEnum):
    DPKG = "dpkg"
    RPM = "rpm"


class SourceKind(StrEnum):
    GITHUB_RELEASE = "github_release"
    GITLAB_RELEASE = "gitlab_release"
    DIRECT = "direct"
    JSON_API = "json_api"
    APT_REPO = "apt_repo"
    RPM_REPO = "rpm_repo"
    ELECTRON = "electron"
    HTML = "html"
    PLAYWRIGHT = "playwright"
    NVCHECKER = "nvchecker"
    CUSTOM = "custom"


class LicenseType(StrEnum):
    OPEN_SOURCE = "open_source"
    FREE_WARE = "freeware"
    COMMERCIAL = "commercial"
    PROPRIETARY = "proprietary"
    UNKNOWN = "unknown"

    @property
    def allows_default_mirror(self) -> bool:
        return self is LicenseType.OPEN_SOURCE


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"
    SKIPPED = "skipped"
    NEEDS_REVIEW = "needs_review"


class RunStatus(StrEnum):
    RUNNING = "running"
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"


class ReviewReason(StrEnum):
    SAME_VERSION_DIFFERENT_HASH = "same_version_different_hash"
    HASH_MISMATCH = "hash_mismatch"
    DOMAIN_CHANGED = "domain_changed"
    ARCH_CHANGED = "arch_changed"
    ARCH_MISSING = "arch_missing"
    VERSION_REGRESSION = "version_regression"
    SIGNATURE_INVALID = "signature_invalid"
    MALWARE_DETECTED = "malware_detected"
    METADATA_MISMATCH = "metadata_mismatch"
    UNAUTHORIZED_REDISTRIBUTION = "unauthorized_redistribution"
    MANUAL_PUBLICATION_REQUIRED = "manual_publication_required"
    DOWNLOAD_TOO_LARGE = "download_too_large"
    INVALID_PACKAGE = "invalid_package"
    AMBIGUOUS_CANDIDATES = "ambiguous_candidates"
    SOURCE_DOMAIN_UNKNOWN = "source_domain_unknown"


@dataclass(frozen=True, slots=True)
class Artifact:
    """A candidate installer discovered from an upstream source."""

    version: str
    url: str
    filename: str
    package_format: PackageFormat
    arch: TargetArch | None = None
    size: int | None = None
    sha256: str | None = None
    sha512: str | None = None
    source_name: str = ""
    published_at: datetime | None = None
    prerelease: bool = False
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def with_fields(self, **changes: Any) -> Artifact:
        from dataclasses import replace

        return replace(self, **changes)


@dataclass(frozen=True, slots=True)
class DownloadedFile:
    path: Path
    size: int
    sha256: str
    content_type: str | None
    final_url: str


@dataclass(frozen=True, slots=True)
class PackageMetadata:
    """Metadata extracted from the real package by dpkg-deb / rpm."""

    package_format: PackageFormat
    name: str
    version: str
    arch: TargetArch
    raw_arch: str
    epoch: int = 0
    release: str | None = None
    depends: tuple[str, ...] = ()
    provides: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    maintainer: str | None = None
    description: str | None = None
    license: str | None = None
    installed_size: int | None = None
    raw: Mapping[str, str] = field(default_factory=dict)

    @property
    def evr(self) -> str:
        parts = [str(self.epoch), self.version]
        if self.release:
            parts.append(self.release)
        return ":".join([str(self.epoch), f"{self.version}-{self.release}" if self.release else self.version])


@dataclass(frozen=True, slots=True)
class PublishedRelease:
    app_id: str
    version: str
    package_format: PackageFormat
    arch: TargetArch
    sha256: str
    filename: str
    size: int
    distribution: DistributionMode
    upstream_url: str
    object_key: str | None = None
    source_name: str | None = None
    published_at: datetime | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class VerifiedArtifact:
    """An artifact that passed download, inspection and security checks."""

    artifact: Artifact
    package: PackageMetadata
    download: DownloadedFile
    object_key: str | None = None
    upload_skipped: bool = False
    staging_id: str | None = None
