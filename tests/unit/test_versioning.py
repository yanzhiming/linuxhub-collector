"""Native Debian/RPM version comparison (no SemVer, no string ordering)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from collector.models import PackageFormat, VersionScheme
from collector.util.versioning import (
    VersionComparator,
    compare_rpm_evr,
    dpkg_compare,
    parse_deb_version,
    parse_rpm_evr,
    rpmvercmp,
    validate_version,
)
from tests.support import DPKG_DEB

DEB_CASES = [
    ("1.0", "1.0-1", -1),
    ("1.0-1", "1.0", 1),
    ("1.0", "1.0-0", 0),
    ("1.0~rc1", "1.0", -1),
    ("1.0~~", "1.0~", -1),
    ("1:1.0", "2.0", 1),
    ("1.0-1", "1.0-2", -1),
    ("1.0-1~bpo1", "1.0-1", -1),
    ("1.2.3-10", "1.2.3-9", 1),
    ("1.0+dfsg1", "1.0", 1),
    ("0:1.0", "1.0", 0),
    ("1.0a", "1.0", 1),
]

RPM_CASES = [
    ("1.0", "1.0-1", -1),
    ("1.0-1", "1.0", 1),
    ("1.0~rc1", "1.0", -1),
    ("1.0^git1", "1.0", 1),
    ("2.0", "1.99", 1),
    ("1.10", "1.9", 1),
    ("1:1.0", "2.0", 1),
    ("1.0-2", "1.0-1", 1),
    ("1.0", "1.0", 0),
    ("0:1.0", "1.0", 0),
    ("1.0^", "1.0", 1),
]


def _sign(value: int) -> int:
    return (value > 0) - (value < 0)


@pytest.mark.parametrize(("left", "right", "expected"), DEB_CASES)
def test_dpkg_ordering(left: str, right: str, expected: int) -> None:
    assert _sign(dpkg_compare(left, right)) == expected
    assert _sign(dpkg_compare(right, left)) == -expected


@pytest.mark.parametrize(("left", "right", "expected"), RPM_CASES)
def test_rpm_ordering(left: str, right: str, expected: int) -> None:
    assert _sign(compare_rpm_evr(left, right)) == expected
    assert _sign(compare_rpm_evr(right, left)) == -expected


def test_debian_parsing() -> None:
    assert parse_deb_version("2:1.2.3-4") == (2, "1.2.3", "4")
    assert parse_deb_version("1.0") == (0, "1.0", "")
    assert parse_deb_version("1.0-1-2") == (0, "1.0-1", "2")
    with pytest.raises(ValueError):
        parse_deb_version("x:1.0")


def test_rpm_parsing() -> None:
    assert parse_rpm_evr("1:2.3-4.el9") == (1, "2.3", "4.el9")
    assert parse_rpm_evr("2.3") == (0, "2.3", None)
    with pytest.raises(ValueError):
        parse_rpm_evr("nope:1.0")


def test_comparator_is_scheme_aware() -> None:
    dpkg = VersionComparator(VersionScheme.DPKG)
    rpm = VersionComparator(VersionScheme.RPM)
    assert dpkg.compare("1.0-1", "1.0") > 0
    assert rpm.max(["1.0", "1.0~rc1", "1.0-2"]) == "1.0-2"
    assert dpkg.is_same("1.0", "1.0-0")
    assert dpkg.is_newer("2.0", "1.9")
    assert not dpkg.is_newer("1.0", "1.0")


def test_validate_version_rejects_garbage() -> None:
    assert validate_version(" 1.2.3 ", VersionScheme.DPKG) == "1.2.3"
    with pytest.raises(ValueError):
        validate_version("", VersionScheme.DPKG)
    with pytest.raises(ValueError):
        validate_version("1.0 bad", VersionScheme.RPM)
    with pytest.raises(ValueError):
        validate_version("x" * 300, VersionScheme.DPKG)


def _dpkg_binary() -> str | None:
    if DPKG_DEB:
        sibling = Path(DPKG_DEB).with_name("dpkg")
        if sibling.is_file():
            return str(sibling)
    return shutil.which("dpkg")


@pytest.mark.skipif(not DPKG_DEB, reason="dpkg reference binaries are not available")
def test_dpkg_parity_with_reference_tool() -> None:
    binary = _dpkg_binary()
    if not binary:
        pytest.skip("dpkg reference binary is not available")

    def reference(left: str, right: str) -> int:
        if subprocess.run([binary, "--compare-versions", left, "lt", right]).returncode == 0:
            return -1
        if subprocess.run([binary, "--compare-versions", left, "eq", right]).returncode == 0:
            return 0
        return 1

    mismatches = [
        (left, right)
        for left, right, _ in DEB_CASES
        if _sign(dpkg_compare(left, right)) != reference(left, right)
    ]
    assert mismatches == []


@pytest.mark.skipif(shutil.which("rpm") is None, reason="rpm is not installed")
def test_rpm_parity_with_librpm() -> None:
    def reference(left: str, right: str) -> int:
        expression = f'%{{lua:print(rpm.vercmp("{left}","{right}"))}}'
        completed = subprocess.run(
            ["rpm", "--eval", expression],
            capture_output=True,
            text=True,
            check=True,
        )
        return _sign(int(completed.stdout.strip()))

    mismatches = [
        (left, right)
        for left, right, _ in RPM_CASES
        if ":" not in left + right
        and _sign(rpmvercmp(left, right)) != reference(left, right)
    ]
    assert mismatches == []


def test_scheme_selection_for_formats() -> None:
    from tests.support import build_app

    app = build_app()
    assert app.scheme_for(PackageFormat.DEB) is VersionScheme.DPKG
    assert app.scheme_for(PackageFormat.RPM) is VersionScheme.RPM
