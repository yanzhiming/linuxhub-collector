"""SSRF allowlisting, secret redaction, file-type checks and scan semantics."""

from __future__ import annotations

from pathlib import Path

import pytest

from collector.errors import BlockedURL, IntegrityError, PackageFormatError, ScanError
from collector.http.security import DomainAllowlist, UrlGuard
from collector.models import DownloadedFile, PackageFormat
from collector.packages.filetype import DetectedFileType, detect_bytes, detect_file_type, validate_installer
from collector.security.integrity import IntegrityVerifier
from collector.security.scan import MalwareScanner
from collector.util.redact import Redactor
from tests.support import DEB_FIXTURE, RPM_FIXTURE, build_settings


async def _public_resolver(host: str) -> list[str]:
    return ["93.184.216.34"]


def test_domain_allowlist_exact_and_wildcard() -> None:
    allowlist = DomainAllowlist(["github.com", "*.example.com", "MiXeD.Case"])
    assert allowlist.allows("github.com")
    assert allowlist.allows("api.example.com")
    assert allowlist.allows("example.com")
    assert allowlist.allows("mixed.case")
    assert not allowlist.allows("evil.example.com.attacker.net")
    assert not allowlist.allows("notgithub.com")
    assert not allowlist.allows(None)
    assert len(allowlist) == 3


async def test_url_guard_accepts_public_allowlisted_host() -> None:
    guard = UrlGuard(
        DomainAllowlist(["example.com"]),
        resolver=_public_resolver,
    )
    await guard.validate("https://example.com/path")


async def test_url_guard_rejects_unknown_host() -> None:
    guard = UrlGuard(DomainAllowlist(["example.com"]), resolver=_public_resolver)
    with pytest.raises(BlockedURL):
        await guard.validate("https://attacker.test/file")


async def test_url_guard_rejects_private_resolution() -> None:
    async def resolver(host: str) -> list[str]:
        return ["10.0.0.5"]

    guard = UrlGuard(DomainAllowlist(["example.com"]), resolver=resolver)
    with pytest.raises(BlockedURL):
        await guard.validate("https://example.com/file")


async def test_url_guard_rejects_http_credentials_ports_and_schemes() -> None:
    guard = UrlGuard(DomainAllowlist(["example.com"]), resolver=_public_resolver)
    with pytest.raises(BlockedURL):
        await guard.validate("http://example.com/file")
    with pytest.raises(BlockedURL):
        await guard.validate("ftp://example.com/file")
    with pytest.raises(BlockedURL):
        await guard.validate("https://user:pass@example.com/file")
    with pytest.raises(BlockedURL):
        await guard.validate("https://example.com:8443/file")
    with pytest.raises(BlockedURL):
        await guard.validate("https://127.0.0.1/file")


async def test_url_guard_development_mode_allows_local_http() -> None:
    guard = UrlGuard(
        DomainAllowlist(["testserver"]),
        allow_http=True,
        allow_private_networks=True,
        resolver=_public_resolver,
    )
    await guard.validate("http://testserver:8080/file.deb")
    await guard.validate("http://127.0.0.1:8000/file.deb")


async def test_url_guard_extra_domains_are_scoped() -> None:
    base = UrlGuard(DomainAllowlist(["example.com"]), resolver=_public_resolver)
    scoped = base.with_extra_domains(["downloads.example.net"])
    await scoped.validate("https://downloads.example.net/file")
    with pytest.raises(BlockedURL):
        await base.validate("https://downloads.example.net/file")


def test_redactor_removes_registered_and_common_secrets() -> None:
    redactor = Redactor(["s3cr3t-value", "cos-secret-key"])
    text = (
        "password=s3cr3t-value token=abc123 "
        "Authorization: Bearer abcdefghijklmnop "
        "https://user:pass@example.com/file?api_key=xyz&page=1 "
        "cos-secret-key"
    )
    redacted = redactor.redact_text(text)
    assert "s3cr3t-value" not in redacted
    assert "cos-secret-key" not in redacted
    assert "abc123" not in redacted
    assert "user:pass" not in redacted
    assert "abcdefghijklmnop" not in redacted
    assert "page=1" in redacted

    mapping = redactor.redact_mapping(
        {"password": "plain", "nested": {"token": "abc"}, "url": "https://example.com?token=1"}
    )
    assert mapping["password"] == "***"
    assert mapping["nested"]["token"] == "***"
    assert "token=1" not in mapping["url"]


def test_file_type_detection_uses_real_magic() -> None:
    assert detect_bytes(b"") is DetectedFileType.EMPTY
    assert detect_bytes(b"<html><body>error</body></html>") is DetectedFileType.HTML
    assert detect_bytes(b"PK\x03\x04rest") is DetectedFileType.ZIP
    assert detect_bytes(b"\x7fELF....") is DetectedFileType.ELF
    assert detect_file_type(DEB_FIXTURE) is DetectedFileType.DEB
    assert detect_file_type(RPM_FIXTURE) is DetectedFileType.RPM


def test_validate_installer_rejects_disguised_downloads(tmp_path: Path) -> None:
    fake = tmp_path / "package.deb"
    fake.write_bytes(b"<html>404 not found</html>")
    with pytest.raises(PackageFormatError):
        validate_installer(fake, PackageFormat.DEB)
    with pytest.raises(PackageFormatError):
        validate_installer(DEB_FIXTURE, PackageFormat.RPM)


async def test_scanner_fails_closed_when_required() -> None:
    settings = build_settings()
    scanner = MalwareScanner(settings.security.model_copy(update={"clamav_required": True}))
    with pytest.raises(ScanError):
        await scanner.scan(str(DEB_FIXTURE))


async def test_scanner_can_skip_when_not_required() -> None:
    settings = build_settings()
    result = await MalwareScanner(settings.security).scan(str(DEB_FIXTURE))
    assert result.clean is True
    assert "skipped" in (result.detail or "")


def test_integrity_verifier_detects_hash_mismatch(tmp_path: Path) -> None:
    settings = build_settings()
    payload = b"payload"
    path = tmp_path / "payload.deb"
    path.write_bytes(payload)
    download = DownloadedFile(path=path, size=7, sha256="0" * 64, content_type=None, final_url="")
    verifier = IntegrityVerifier(settings.security, settings.tools)
    with pytest.raises(IntegrityError):
        verifier.verify_sha256(download, "1" * 64)
    verifier.verify_sha256(download, None)
