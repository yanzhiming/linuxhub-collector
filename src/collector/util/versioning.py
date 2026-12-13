"""Native package version comparison.

Two different algorithms are implemented because Debian and RPM versions are
not SemVer and must never be compared with string ordering or a unified scheme:

* ``dpkg_compare`` implements Debian Policy §5.6.12 (epoch / upstream /
  debian-revision, with ``~`` sorting before the empty string).
* ``rpmvercmp`` is a faithful port of librpm's ``rpmvercmp.c`` (including
  ``~`` and ``^`` separators) and ``compare_rpm_evr`` mirrors
  ``rpmVersionCompare`` (release only compared when both sides have one).
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Final

from collector.models import VersionScheme

_MAX_VERSION_LENGTH: Final = 256


def _is_ascii_digit(char: str) -> bool:
    return "0" <= char <= "9"


def _is_ascii_alpha(char: str) -> bool:
    return char.isascii() and char.isalpha()


def _sign(value: int) -> int:
    return (value > 0) - (value < 0)


# ---------------------------------------------------------------------------
# Debian
# ---------------------------------------------------------------------------


def parse_deb_version(version: str) -> tuple[int, str, str]:
    """Split a Debian version into ``(epoch, upstream, revision)``.

    A missing revision is represented by the empty string, matching dpkg's
    ``verrevcmp`` behaviour rather than an artificial ``0``.
    """
    value = version.strip()
    if not value:
        raise ValueError("empty Debian version")
    epoch = 0
    rest = value
    if ":" in value:
        raw_epoch, rest = value.split(":", 1)
        if not raw_epoch.isdigit():
            raise ValueError(f"invalid Debian epoch in {version!r}")
        epoch = int(raw_epoch)
    upstream, _, revision = rest.rpartition("-")
    if not upstream:
        return epoch, rest, ""
    return epoch, upstream, revision


def _deb_order(char: str | None) -> int:
    if char is None:
        return 0
    if char == "~":
        return -1
    if _is_ascii_digit(char):
        return 0
    if _is_ascii_alpha(char):
        return ord(char)
    return ord(char) + 256


def _deb_verrevcmp(left: str, right: str) -> int:
    i = j = 0
    left_len, right_len = len(left), len(right)
    while i < left_len or j < right_len:
        first_diff = 0
        while (i < left_len and not _is_ascii_digit(left[i])) or (
            j < right_len and not _is_ascii_digit(right[j])
        ):
            left_order = _deb_order(left[i] if i < left_len else None)
            right_order = _deb_order(right[j] if j < right_len else None)
            if left_order != right_order:
                return -1 if left_order < right_order else 1
            i += 1
            j += 1
        while i < left_len and left[i] == "0":
            i += 1
        while j < right_len and right[j] == "0":
            j += 1
        while i < left_len and j < right_len and _is_ascii_digit(left[i]) and _is_ascii_digit(right[j]):
            if first_diff == 0:
                first_diff = ord(left[i]) - ord(right[j])
            i += 1
            j += 1
        if i < left_len and _is_ascii_digit(left[i]):
            return 1
        if j < right_len and _is_ascii_digit(right[j]):
            return -1
        if first_diff:
            return _sign(first_diff)
    return 0


@lru_cache(maxsize=4096)
def dpkg_compare(left: str, right: str) -> int:
    """Compare two Debian versions using dpkg's ordering rules."""
    left_epoch, left_upstream, left_revision = parse_deb_version(left)
    right_epoch, right_upstream, right_revision = parse_deb_version(right)
    if left_epoch != right_epoch:
        return _sign(left_epoch - right_epoch)
    result = _deb_verrevcmp(left_upstream, right_upstream)
    if result:
        return result
    return _deb_verrevcmp(left_revision, right_revision)


# ---------------------------------------------------------------------------
# RPM
# ---------------------------------------------------------------------------


@lru_cache(maxsize=8192)
def rpmvercmp(left: str, right: str) -> int:
    """Port of librpm ``rpmvercmp`` (ASCII-only, ``~``/``^`` aware)."""
    if left == right:
        return 0

    i = j = 0
    left_len, right_len = len(left), len(right)

    while i < left_len or j < right_len:
        while i < left_len and not _is_ascii_digit(left[i]) and not _is_ascii_alpha(left[i]) and left[i] not in "~^":
            i += 1
        while j < right_len and not _is_ascii_digit(right[j]) and not _is_ascii_alpha(right[j]) and right[j] not in "~^":
            j += 1

        if (i < left_len and left[i] == "~") or (j < right_len and right[j] == "~"):
            if i >= left_len or left[i] != "~":
                return 1
            if j >= right_len or right[j] != "~":
                return -1
            i += 1
            j += 1
            continue

        if (i < left_len and left[i] == "^") or (j < right_len and right[j] == "^"):
            if i >= left_len:
                return -1
            if j >= right_len:
                return 1
            if left[i] != "^":
                return 1
            if right[j] != "^":
                return -1
            i += 1
            j += 1
            continue

        if not (i < left_len and j < right_len):
            break

        segment_start_left, segment_start_right = i, j
        numeric = _is_ascii_digit(left[i])
        if numeric:
            while i < left_len and _is_ascii_digit(left[i]):
                i += 1
            while j < right_len and _is_ascii_digit(right[j]):
                j += 1
        else:
            while i < left_len and _is_ascii_alpha(left[i]):
                i += 1
            while j < right_len and _is_ascii_alpha(right[j]):
                j += 1

        if i == segment_start_left:
            return -1
        if j == segment_start_right:
            return 1 if numeric else -1

        if numeric:
            # Compare the digit runs only; leading zeros are insignificant.
            left_start = segment_start_left
            while left_start < i and left[left_start] == "0":
                left_start += 1
            right_start = segment_start_right
            while right_start < j and right[right_start] == "0":
                right_start += 1
            left_segment = left[left_start:i]
            right_segment = right[right_start:j]
            if len(left_segment) != len(right_segment):
                return 1 if len(left_segment) > len(right_segment) else -1
            if left_segment != right_segment:
                return 1 if left_segment > right_segment else -1
        else:
            left_segment = left[segment_start_left:i]
            right_segment = right[segment_start_right:j]
            if left_segment != right_segment:
                return 1 if left_segment > right_segment else -1

    if i >= left_len and j >= right_len:
        return 0
    return -1 if i >= left_len else 1


def parse_rpm_evr(value: str) -> tuple[int, str, str | None]:
    """Parse ``[epoch:]version[-release]`` into its three components."""
    text = value.strip()
    if not text:
        raise ValueError("empty RPM version")
    epoch = 0
    rest = text
    if ":" in text:
        raw_epoch, rest = text.split(":", 1)
        if not raw_epoch.isdigit():
            raise ValueError(f"invalid RPM epoch in {value!r}")
        epoch = int(raw_epoch)
    if "-" in rest:
        version, release = rest.rsplit("-", 1)
    else:
        version, release = rest, None
    if not version:
        raise ValueError(f"invalid RPM version {value!r}")
    return epoch, version, release


@lru_cache(maxsize=4096)
def compare_rpm_evr(left: str, right: str) -> int:
    """librpm EVR comparison (missing release sorts before a present one)."""
    left_epoch, left_version, left_release = parse_rpm_evr(left)
    right_epoch, right_version, right_release = parse_rpm_evr(right)
    if left_epoch != right_epoch:
        return _sign(left_epoch - right_epoch)
    result = rpmvercmp(left_version, right_version)
    if result:
        return result
    return rpmvercmp(left_release or "", right_release or "")


# ---------------------------------------------------------------------------
# Public helpers
# ---------------------------------------------------------------------------


def validate_version(version: str, scheme: VersionScheme) -> str:
    cleaned = version.strip()
    if not cleaned:
        raise ValueError("version must not be empty")
    if len(cleaned) > _MAX_VERSION_LENGTH:
        raise ValueError(f"version longer than {_MAX_VERSION_LENGTH} characters")
    if any(char.isspace() or ord(char) < 0x20 for char in cleaned):
        raise ValueError(f"version contains whitespace/control characters: {cleaned!r}")
    if scheme is VersionScheme.DPKG:
        parse_deb_version(cleaned)
    else:
        parse_rpm_evr(cleaned)
    return cleaned


@dataclass(frozen=True, slots=True)
class VersionComparator:
    scheme: VersionScheme

    def compare(self, left: str, right: str) -> int:
        if self.scheme is VersionScheme.DPKG:
            return dpkg_compare(left, right)
        return compare_rpm_evr(left, right)

    def is_newer(self, candidate: str, current: str | None) -> bool:
        if current is None:
            return True
        return self.compare(candidate, current) > 0

    def is_same(self, left: str, right: str) -> bool:
        return self.compare(left, right) == 0

    def max(self, versions: list[str]) -> str | None:
        winner: str | None = None
        for version in versions:
            if winner is None or self.compare(version, winner) > 0:
                winner = version
        return winner
