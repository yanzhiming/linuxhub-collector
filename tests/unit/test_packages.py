"""Package inspection with real dpkg-deb/rpm binaries and metadata comparison."""

from __future__ import annotations

import pytest

from collector.errors import PackageFormatError, PackageToolMissing
from collector.models import PackageFormat, PackageMetadata, TargetArch, VersionScheme
from collector.packages.compare import package_evr, upstream_matches_package
from collector.packages.filetype import DetectedFileType
from collector.packages.inspector import PackageInspector
from tests.support import DPKG_AVAILABLE, DEB_FIXTURE, RPM_AVAILABLE, RPM_FIXTURE, build_settings


def _inspector() -> PackageInspector:
    return PackageInspector(build_settings().tools)


def test_detect_format_from_magic() -> None:
    assert PackageInspector.detect_format(DEB_FIXTURE) is PackageFormat.DEB
    assert PackageInspector.detect_format(RPM_FIXTURE) is PackageFormat.RPM


async def test_inspect_debian_package() -> None:
    if not DPKG_AVAILABLE:
        pytest.skip("dpkg-deb is not available")
    metadata = await _inspector().inspect(DEB_FIXTURE, PackageFormat.DEB)
    assert metadata.package_format is PackageFormat.DEB
    assert metadata.name == "sample-app"
    assert metadata.version == "1.2.3-1"
    assert metadata.arch is TargetArch.X86_64
    assert metadata.raw_arch == "amd64"
    assert metadata.maintainer and "Example" in metadata.maintainer
    assert any(dependency.startswith("libc6") for dependency in metadata.depends)
    assert metadata.raw["Package"] == "sample-app"


async def test_inspect_rpm_package() -> None:
    if not RPM_AVAILABLE:
        pytest.skip("rpm is not available")
    metadata = await _inspector().inspect(RPM_FIXTURE, PackageFormat.RPM)
    assert metadata.package_format is PackageFormat.RPM
    assert metadata.name == "basesystem"
    assert metadata.version == "11"
    assert metadata.release == "13.el9"
    assert metadata.arch is TargetArch.ALL
    assert metadata.raw_arch == "noarch"
    assert metadata.provides


async def test_wrong_format_is_rejected() -> None:
    if not DPKG_AVAILABLE:
        pytest.skip("dpkg-deb is not available")
    with pytest.raises(PackageFormatError):
        await _inspector().inspect(DEB_FIXTURE, PackageFormat.RPM)


async def test_missing_tool_is_reported() -> None:
    from collector.settings import ToolSettings

    inspector = PackageInspector(
        ToolSettings(dpkg_deb_bin="dpkg-deb-definitely-missing", rpm_bin="rpm-definitely-missing")
    )
    with pytest.raises(PackageToolMissing):
        await inspector.inspect(DEB_FIXTURE, PackageFormat.DEB)


def _deb_metadata(version: str = "1.2.3-1") -> PackageMetadata:
    return PackageMetadata(
        package_format=PackageFormat.DEB,
        name="sample-app",
        version=version,
        arch=TargetArch.X86_64,
        raw_arch="amd64",
    )


def _rpm_metadata(version: str = "11", release: str | None = "13.el9", epoch: int = 0) -> PackageMetadata:
    return PackageMetadata(
        package_format=PackageFormat.RPM,
        name="basesystem",
        version=version,
        arch=TargetArch.ALL,
        raw_arch="noarch",
        epoch=epoch,
        release=release,
    )


def test_package_evr() -> None:
    assert package_evr(_deb_metadata()) == "1.2.3-1"
    assert package_evr(_rpm_metadata()) == "11-13.el9"
    assert package_evr(_rpm_metadata(epoch=2)) == "2:11-13.el9"


def test_upstream_matches_debian_package() -> None:
    metadata = _deb_metadata()
    assert upstream_matches_package("1.2.3", metadata, VersionScheme.DPKG)
    assert upstream_matches_package("1.2.3-1", metadata, VersionScheme.DPKG)
    assert not upstream_matches_package("1.2.4", metadata, VersionScheme.DPKG)
    assert not upstream_matches_package("1.2.3-2", metadata, VersionScheme.DPKG)


def test_upstream_matches_rpm_package() -> None:
    metadata = _rpm_metadata()
    assert upstream_matches_package("11", metadata, VersionScheme.RPM)
    assert upstream_matches_package("11-13.el9", metadata, VersionScheme.RPM)
    assert not upstream_matches_package("12", metadata, VersionScheme.RPM)
    assert not upstream_matches_package("11-14.el9", metadata, VersionScheme.RPM)


def test_detected_type_enum_values() -> None:
    assert DetectedFileType.DEB.value == "deb"
    assert DetectedFileType.RPM.value == "rpm"
