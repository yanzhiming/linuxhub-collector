"""Real file-type detection for downloaded installers (never trust extensions)."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path

from collector.errors import PackageFormatError
from collector.models import PackageFormat


class DetectedFileType(StrEnum):
    DEB = "deb"
    RPM = "rpm"
    ELF = "elf"
    ZIP = "zip"
    GZIP = "gzip"
    XZ = "xz"
    SEVEN_ZIP = "7z"
    HTML = "html"
    TEXT = "text"
    EMPTY = "empty"
    UNKNOWN = "unknown"


_SNIFF_BYTES = 1024


def detect_bytes(head: bytes) -> DetectedFileType:
    if not head:
        return DetectedFileType.EMPTY
    if head.startswith(b"!<arch>\n") and b"debian-binary" in head[:_SNIFF_BYTES]:
        return DetectedFileType.DEB
    if head.startswith(b"\xed\xab\xee\xdb"):
        return DetectedFileType.RPM
    if head.startswith(b"\x7fELF"):
        return DetectedFileType.ELF
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return DetectedFileType.ZIP
    if head.startswith(b"\x1f\x8b"):
        return DetectedFileType.GZIP
    if head.startswith(b"\xfd7zXZ\x00"):
        return DetectedFileType.XZ
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return DetectedFileType.SEVEN_ZIP
    stripped = head.lstrip().lower()
    if stripped.startswith(b"<!doctype html") or stripped.startswith(b"<html"):
        return DetectedFileType.HTML
    if b"\x00" not in head:
        return DetectedFileType.TEXT
    return DetectedFileType.UNKNOWN


def detect_file_type(path: Path) -> DetectedFileType:
    try:
        with path.open("rb") as handle:
            head = handle.read(_SNIFF_BYTES)
    except OSError as exc:
        raise PackageFormatError(f"cannot read downloaded file {path.name}: {exc}") from exc
    return detect_bytes(head)


_EXPECTED: dict[PackageFormat, DetectedFileType] = {
    PackageFormat.DEB: DetectedFileType.DEB,
    PackageFormat.RPM: DetectedFileType.RPM,
}


def validate_installer(path: Path, expected_format: PackageFormat) -> DetectedFileType:
    detected = detect_file_type(path)
    expected = _EXPECTED[expected_format]
    if detected is not expected:
        detail = {
            DetectedFileType.ELF: "a raw executable is not an installer",
            DetectedFileType.ZIP: "an archive is not a DEB/RPM package",
            DetectedFileType.HTML: "an HTML/error page was downloaded instead of a package",
            DetectedFileType.TEXT: "a text/error page was downloaded instead of a package",
            DetectedFileType.GZIP: "a compressed tarball is not a DEB/RPM package",
            DetectedFileType.EMPTY: "the download was empty",
        }.get(detected, "unexpected content")
        raise PackageFormatError(
            f"downloaded file {path.name} is {detected.value}, expected {expected.value}: {detail}"
        )
    return detected
