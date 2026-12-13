"""Environment and schema diagnostics (``python -m collector doctor``)."""

from __future__ import annotations

import asyncio
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from collector import __version__
from collector.adapters.custom.registry import collector_names
from collector.config.loader import RuleLoader
from collector.config.schema import SourceKind
from collector.db.engine import create_db_engine
from collector.db.repository import CollectorRepository
from collector.models import PackageFormat
from collector.settings import Settings
from collector.storage.cos import CosStorage


@dataclass(frozen=True, slots=True)
class CheckResult:
    name: str
    status: str  # ok | warn | fail
    detail: str


async def run_doctor(settings: Settings, *, network: bool = False) -> list[CheckResult]:
    results: list[CheckResult] = []
    results.append(_python_check())
    results.append(_config_check(settings))
    rule_issues, formats, source_kinds = _inspect_rules(settings)
    results.extend(_tool_checks(settings, formats, source_kinds))
    results.append(_workdir_check(settings))
    results.extend(_credential_checks(settings))
    results.append(await _database_check(settings, network=network))
    results.append(await _cos_check(settings, network=network))
    if rule_issues:
        results.append(
            CheckResult(
                "rules",
                "fail",
                f"{len(rule_issues)} rule issue(s): " + "; ".join(str(issue) for issue in rule_issues[:5]),
            )
        )
    else:
        results.append(CheckResult("rules", "ok", "all YAML rules validate"))
    return results


def _python_check() -> CheckResult:
    if sys.version_info < (3, 12):
        return CheckResult("python", "fail", f"Python {sys.version.split()[0]} found; 3.12 is required")
    return CheckResult(
        "python", "ok", f"Python {sys.version.split()[0]} (collector {__version__})"
    )


def _config_check(settings: Settings) -> CheckResult:
    if not settings.config_dir.is_dir():
        return CheckResult("config", "fail", f"config directory not found: {settings.config_dir}")
    count = len(list(settings.apps_dir.rglob("*.yaml"))) if settings.apps_dir.is_dir() else 0
    return CheckResult(
        "config",
        "ok",
        f"{settings.config_dir} ({count} rule file(s), env={settings.env})",
    )


def _inspect_rules(settings: Settings) -> tuple[list[object], set[PackageFormat], set[SourceKind]]:
    loader = RuleLoader(settings.apps_dir)
    issues = loader.issues()
    formats: set[PackageFormat] = set()
    kinds: set[SourceKind] = set()
    try:
        ruleset = loader.load_all()
    except Exception:
        return issues, formats, kinds
    registered = set(collector_names())
    for rule in ruleset.apps:
        formats.update(rule.formats)
        for source in (*rule.sources, *rule.fallback_sources):
            kinds.add(source.kind)
            if source.kind is SourceKind.CUSTOM:
                if source.collector not in registered:  # type: ignore[attr-defined]
                    issues.append(f"{rule.id}: custom collector {source.collector!r} is not registered")  # type: ignore[attr-defined]
    return issues, formats, kinds


def _tool_checks(
    settings: Settings, formats: set[PackageFormat], kinds: set[SourceKind]
) -> list[CheckResult]:
    results: list[CheckResult] = []
    for label, binary, needed in (
        ("dpkg-deb", settings.tools.dpkg_deb_bin, PackageFormat.DEB in formats),
        ("rpm", settings.tools.rpm_bin, PackageFormat.RPM in formats),
    ):
        found = shutil.which(binary)
        if found:
            results.append(CheckResult(label, "ok", found))
        else:
            results.append(
                CheckResult(
                    label,
                    "fail" if needed else "warn",
                    f"binary {binary!r} not found; required to inspect {'DEB' if label == 'dpkg-deb' else 'RPM'} packages",
                )
            )
    clamav = shutil.which(settings.security.clamav_bin)
    if clamav:
        results.append(CheckResult("clamav", "ok", clamav))
    else:
        results.append(
            CheckResult(
                "clamav",
                "fail" if settings.security.clamav_required else "warn",
                f"{settings.security.clamav_bin!r} not found; publication is blocked while ClamAV is required",
            )
        )
    if settings.security.apt_require_signature or settings.security.rpm_require_signature:
        gpg = shutil.which(settings.security.gpg_bin)
        if gpg and settings.security.gpg_keyring and Path(settings.security.gpg_keyring).is_file():
            results.append(CheckResult("gpg", "ok", f"{gpg} (keyring {settings.security.gpg_keyring})"))
        else:
            results.append(
                CheckResult(
                    "gpg",
                    "fail",
                    "repository signatures are required but gpg binary/keyring is missing",
                )
            )
    if SourceKind.PLAYWRIGHT in kinds:
        try:
            import playwright  # noqa: F401

            cache = settings.tools.playwright_browsers_path or Path.home() / ".cache" / "ms-playwright"
            status = "ok" if Path(cache).exists() else "warn"
            results.append(
                CheckResult(
                    "playwright",
                    status,
                    f"Playwright installed; browser cache {cache} "
                    + ("found" if Path(cache).exists() else "missing (run `playwright install chromium`)"),
                )
            )
        except ImportError:
            results.append(CheckResult("playwright", "fail", "Playwright is not installed"))
    return results


def _workdir_check(settings: Settings) -> CheckResult:
    try:
        settings.work_dir.mkdir(parents=True, exist_ok=True)
        probe = settings.work_dir / ".doctor-write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return CheckResult("workdir", "ok", str(settings.work_dir))
    except OSError as exc:
        return CheckResult("workdir", "fail", f"{settings.work_dir} is not writable: {exc}")


def _credential_checks(settings: Settings) -> list[CheckResult]:
    results: list[CheckResult] = []
    if settings.env == "production":
        results.append(
            CheckResult(
                "mysql-tls",
                "ok" if settings.mysql.tls and settings.mysql.ssl_verify_cert else "fail",
                "TLS with certificate verification"
                if settings.mysql.tls
                else "TLS disabled in production",
            )
        )
    if settings.cos.enabled:
        missing = [
            name
            for name, value in (
                ("LINUXHUB_COS_SECRET_ID", settings.cos.secret_id.get_secret_value()),
                ("LINUXHUB_COS_SECRET_KEY", settings.cos.secret_key.get_secret_value()),
                ("LINUXHUB_COS_BUCKET", settings.cos.bucket),
            )
            if not value
        ]
        results.append(
            CheckResult(
                "cos-config",
                "fail" if missing else "ok",
                f"missing: {', '.join(missing)}" if missing else f"bucket {settings.cos.bucket}",
            )
        )
    if not settings.mysql.password.get_secret_value():
        results.append(
            CheckResult("mysql-password", "warn", "LINUXHUB_MYSQL_PASSWORD is empty")
        )
    return results


async def _database_check(settings: Settings, *, network: bool) -> CheckResult:
    if not network:
        return CheckResult("mysql", "warn", "skipped (run with --network to verify connectivity and schema)")
    engine = create_db_engine(settings.mysql)
    try:
        repository = CollectorRepository(engine)
        await asyncio.to_thread(repository.ping)
        issues = await asyncio.to_thread(repository.schema_issues)
        if issues:
            return CheckResult("mysql-schema", "fail", "; ".join(issues[:10]))
        return CheckResult("mysql", "ok", settings.mysql.masked_dsn())
    except Exception as exc:
        return CheckResult("mysql", "fail", str(exc)[:500])
    finally:
        await asyncio.to_thread(engine.dispose)


async def _cos_check(settings: Settings, *, network: bool) -> CheckResult:
    if not settings.cos.enabled:
        return CheckResult("cos", "warn", "COS is disabled")
    if not network:
        return CheckResult("cos", "warn", "skipped (run with --network to verify credentials)")
    storage = CosStorage(settings.cos)
    try:
        probe_key = f"{settings.cos.normalized_prefix}/.doctor-probe"
        await storage.head_object(probe_key)
        return CheckResult("cos", "ok", f"credentials work for bucket {settings.cos.bucket}")
    except Exception as exc:
        return CheckResult("cos", "fail", str(exc)[:500])
