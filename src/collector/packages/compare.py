"""Compare upstream version strings with native package metadata versions."""

from __future__ import annotations

from collector.models import PackageMetadata, VersionScheme
from collector.util.versioning import (
    dpkg_compare,
    parse_deb_version,
    parse_rpm_evr,
    rpmvercmp,
)


def package_evr(metadata: PackageMetadata) -> str:
    parts = []
    if metadata.epoch:
        parts.append(f"{metadata.epoch}:")
    parts.append(metadata.version)
    if metadata.release:
        parts.append(f"-{metadata.release}")
    return "".join(parts)


def upstream_matches_package(
    upstream_version: str, metadata: PackageMetadata, scheme: VersionScheme
) -> bool:
    """Return True when the upstream version is consistent with the package.

    Upstream tags normally omit the Debian revision / RPM release (and epoch),
    so those components only participate when the upstream string provides them.
    """
    if scheme is VersionScheme.DPKG:
        try:
            upstream_epoch, upstream_core, upstream_revision = parse_deb_version(upstream_version)
            package_epoch, package_core, package_revision = parse_deb_version(metadata.version)
        except ValueError:
            return False
        if upstream_epoch and package_epoch and upstream_epoch != package_epoch:
            return False
        if dpkg_compare(upstream_core, package_core) != 0:
            return False
        if upstream_revision and dpkg_compare(upstream_revision, package_revision) != 0:
            return False
        return True

    try:
        upstream_epoch, upstream_core, upstream_release = parse_rpm_evr(upstream_version)
        package_epoch, package_core, package_release = parse_rpm_evr(package_evr(metadata))
    except ValueError:
        return False
    if upstream_epoch and package_epoch and upstream_epoch != package_epoch:
        return False
    if rpmvercmp(upstream_core, package_core) != 0:
        return False
    if upstream_release is not None and rpmvercmp(upstream_release, package_release or "") != 0:
        return False
    return True
