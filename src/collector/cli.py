"""Command-line interface (``python -m collector ...``)."""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

import typer

from collector import __version__
from collector.adapters.custom.registry import collector_names
from collector.config.loader import RuleIssue, RuleLoader
from collector.config.schema import AppRule, SourceKind
from collector.db.engine import create_db_engine
from collector.db.repository import CollectorRepository
from collector.doctor import run_doctor
from collector.errors import ConfigError, RulesetError, SettingsError
from collector.http.client import HttpClient
from collector.http.security import DomainAllowlist, UrlGuard
from collector.logging_setup import DatabaseLogHandler, configure_logging
from collector.packages.inspector import PackageInspector
from collector.pipeline.cleanup import CleanupService
from collector.pipeline.core import CollectionPipeline
from collector.pipeline.runner import CollectionRunner
from collector.security.integrity import IntegrityVerifier
from collector.security.scan import MalwareScanner
from collector.settings import Settings
from collector.storage.cos import CosStorage

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    invoke_without_command=True,
    help="LinuxHub DEB/RPM collection pipeline (one-shot CLI, no daemon).",
)


@dataclass(slots=True)
class Services:
    settings: Settings
    http: HttpClient
    storage: CosStorage
    repository: CollectorRepository | None
    log_handler: DatabaseLogHandler | None


def _load_settings() -> Settings:
    env_file = Path(".env")
    try:
        return Settings.from_env(env_file if env_file.is_file() else None)
    except Exception as exc:
        _fail(f"invalid configuration: {exc}", 2)
        raise


def _fail(message: str, code: int = 1) -> None:
    typer.echo(f"error: {message}", file=sys.stderr)
    raise typer.Exit(code)


def _build_http(settings: Settings) -> HttpClient:
    guard = UrlGuard(
        DomainAllowlist(settings.http.domain_allowlist),
        allow_http=settings.http.allow_http,
        allow_private_networks=settings.http.allow_private_networks,
    )
    return HttpClient(settings.http, guard)


@asynccontextmanager
async def _services(settings: Settings, *, database: bool) -> AsyncIterator[Services]:
    http = _build_http(settings)
    storage = CosStorage(settings.cos)
    engine = None
    repository = None
    log_handler: DatabaseLogHandler | None = None
    try:
        if database:
            engine = create_db_engine(settings.mysql)
            repository = CollectorRepository(engine)
            log_handler = configure_logging(settings, enable_database=True)
        yield Services(
            settings=settings,
            http=http,
            storage=storage,
            repository=repository,
            log_handler=log_handler,
        )
    finally:
        await http.aclose()
        if engine is not None:
            engine.dispose()


def _pipeline(services: Services, *, repository_required: bool = True) -> CollectionPipeline:
    if services.repository is None and repository_required:
        raise ConfigError("this command requires a MySQL connection")
    return CollectionPipeline(
        services.settings,
        services.repository,  # type: ignore[arg-type]
        services.http,
        services.storage,
        PackageInspector(services.settings.tools),
        MalwareScanner(services.settings.security),
        IntegrityVerifier(services.settings.security, services.settings.tools),
    )


@app.callback()
def _root(
    version: bool = typer.Option(False, "--version", help="print the collector version and exit"),
) -> None:
    if version:
        typer.echo(f"linuxhub-collector {__version__}")
        raise typer.Exit(0)


@app.command("collect")
def collect(
    due: bool = typer.Option(False, "--due", help="collect applications whose next check is due"),
    all_apps: bool = typer.Option(False, "--all", help="collect every enabled application"),
    app_id: str | None = typer.Option(None, "--app", metavar="APP_ID", help="collect one application"),
) -> None:
    """Run the collection pipeline once and exit."""
    chosen = int(due) + int(all_apps) + int(app_id is not None)
    if chosen != 1:
        _fail("choose exactly one of --due, --all or --app", 2)
    mode = "due" if due else "all" if all_apps else "app"
    settings = _load_settings()
    try:
        summary = asyncio.run(_collect(settings, mode, app_id))
    except (ConfigError, RulesetError, SettingsError) as exc:
        _fail(str(exc), 2)
    except Exception as exc:
        _fail(f"collection failed: {exc}", 1)
    typer.echo(
        json.dumps(
            {
                "run_id": summary.run_id,
                "mode": summary.mode,
                "status": summary.status,
                "total": summary.total,
                "succeeded": summary.succeeded,
                "failed": summary.failed,
                "skipped": summary.skipped,
                "needs_review": summary.needs_review,
                "duration_seconds": summary.duration_seconds,
                "errors": summary.errors,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    raise typer.Exit(0 if summary.status == "success" else 1)


async def _collect(settings: Settings, mode: str, app_id: str | None):
    async with _services(settings, database=True) as services:
        pipeline = _pipeline(services)
        runner = CollectionRunner(
            settings,
            services.repository,  # type: ignore[arg-type]
            pipeline,
            RuleLoader(settings.apps_dir),
            log_handler=services.log_handler,
        )
        return await runner.run(mode, app_ids=[app_id] if app_id else None)


@app.command("discover")
def discover(
    all_apps: bool = typer.Option(False, "--all", help="discover every configured application"),
    app_id: str | None = typer.Option(None, "--app", metavar="APP_ID", help="discover one application"),
    as_json: bool = typer.Option(False, "--json", help="emit machine-readable JSON"),
) -> None:
    """Detect candidate versions without downloading or publishing anything."""
    if int(all_apps) + int(app_id is not None) != 1:
        _fail("choose exactly one of --all or --app", 2)
    settings = _load_settings()
    loader = RuleLoader(settings.apps_dir)
    try:
        rules: Sequence[AppRule]
        if all_apps:
            rules = loader.load_all().apps
        else:
            assert app_id is not None
            rules = [loader.load_app(app_id)]
    except ConfigError as exc:
        _fail(str(exc), 2)
        raise

    async def _run() -> list[dict[str, object]]:
        results: list[dict[str, object]] = []
        async with _services(settings, database=False) as services:
            pipeline = _pipeline(services, repository_required=False)
            for rule in rules:
                discovery = await pipeline.discover(rule)
                results.append(
                    {
                        "app_id": rule.id,
                        "name": rule.name,
                        "source": discovery.source_name,
                        "errors": [{"source": name, "error": error} for name, error in discovery.errors],
                        "candidates": [
                            {
                                "version": artifact.version,
                                "format": artifact.package_format.value,
                                "arch": artifact.arch.value if artifact.arch else None,
                                "filename": artifact.filename,
                                "size": artifact.size,
                                "sha256": artifact.sha256,
                                "url": artifact.url,
                            }
                            for artifact in discovery.artifacts
                        ],
                    }
                )
        return results

    results = asyncio.run(_run())
    if as_json:
        typer.echo(json.dumps(results, ensure_ascii=False, indent=2, default=str))
        return
    for entry in results:
        typer.echo(f"{entry['app_id']} ({entry['name']}) via {entry['source'] or '-'}")
        for candidate in entry["candidates"]:  # type: ignore[union-attr]
            typer.echo(
                f"  {candidate['version']:<18} {candidate['format']:<3} "
                f"{(candidate['arch'] or '?'):<9} {candidate['filename']}"
            )
        for error in entry["errors"]:  # type: ignore[union-attr]
            typer.echo(f"  ! {error['source']}: {error['error']}", err=True)


@app.command("test")
def test_app(
    app_id: str = typer.Option(..., "--app", metavar="APP_ID", help="application id"),
    as_json: bool = typer.Option(True, "--json/--no-json", help="emit JSON report"),
) -> None:
    """Download and verify candidates for one app without touching MySQL or COS."""
    settings = _load_settings()
    try:
        rule = RuleLoader(settings.apps_dir).load_app(app_id)
    except ConfigError as exc:
        _fail(str(exc), 2)
        raise

    async def _run() -> dict[str, object]:
        async with _services(settings, database=False) as services:
            pipeline = _pipeline(services, repository_required=False)
            return await pipeline.dry_run(rule)

    report = asyncio.run(_run())
    if as_json:
        typer.echo(json.dumps(report, ensure_ascii=False, indent=2, default=str))
    else:
        typer.echo(f"{report['app_id']}: source={report['source']} latest={report['latest_version']}")
        for item in report["artifacts"]:  # type: ignore[union-attr]
            typer.echo(f"  [{item['status']}] {item.get('version')} {item['filename']}: {item.get('error', 'ok')}")
    failed = [item for item in report["artifacts"] if item.get("status") == "failed"]  # type: ignore[union-attr]
    raise typer.Exit(1 if failed else 0)


@app.command("validate")
def validate() -> None:
    """Validate every YAML rule without network access."""
    settings = _load_settings()
    loader = RuleLoader(settings.apps_dir)
    issues = list(loader.issues())
    registered = set(collector_names())
    rule_count = 0
    try:
        ruleset = loader.load_all()
        rule_count = len(ruleset.apps)
        for rule in ruleset.apps:
            for source in (*rule.sources, *rule.fallback_sources):
                if source.kind is SourceKind.CUSTOM and source.collector not in registered:  # type: ignore[attr-defined]
                    issues.append(
                        RuleIssue(
                            ruleset.path_of(rule.id) or settings.apps_dir,
                            rule.id,
                            f"custom collector {source.collector!r} is not registered",  # type: ignore[attr-defined]
                        )
                    )
    except RulesetError:
        pass
    if issues:
        typer.echo(f"{len(issues)} problem(s) found:", err=True)
        for issue in issues:
            typer.echo(f"  - {issue}", err=True)
        raise typer.Exit(1)
    typer.echo(f"OK: {rule_count} rule(s) validated from {settings.apps_dir}")


@app.command("doctor")
def doctor(
    network: bool = typer.Option(False, "--network", help="verify MySQL/COS connectivity as well"),
) -> None:
    """Check tooling, configuration, schema contract and credentials."""
    settings = _load_settings()
    results = asyncio.run(run_doctor(settings, network=network))
    failed = False
    for result in results:
        marker = {"ok": "OK", "warn": "WARN", "fail": "FAIL"}[result.status]
        typer.echo(f"[{marker}] {result.name}: {result.detail}")
        failed = failed or result.status == "fail"
    raise typer.Exit(1 if failed else 0)


@app.command("cleanup")
def cleanup(
    dry_run: bool = typer.Option(False, "--dry-run", help="report what would be removed"),
) -> None:
    """Remove stale temp directories and orphaned COS objects."""
    settings = _load_settings()

    async def _run() -> dict[str, object]:
        async with _services(settings, database=True) as services:
            service = CleanupService(
                settings,
                services.repository,  # type: ignore[arg-type]
                services.storage,
            )
            report = await service.run(dry_run=dry_run)
            if services.log_handler is not None:
                entries = services.log_handler.drain(500)
                if entries and services.repository is not None:
                    await asyncio.to_thread(services.repository.insert_logs, entries)
            return {
                "dry_run": report.dry_run,
                "temp_dirs_removed": report.temp_dirs_removed,
                "staging_scanned": report.staging_scanned,
                "objects_deleted": report.objects_deleted,
                "objects_missing": report.objects_missing,
                "rows_committed": report.rows_committed,
                "rows_orphaned": report.rows_orphaned,
                "errors": report.errors,
            }

    report = asyncio.run(_run())
    typer.echo(json.dumps(report, ensure_ascii=False, indent=2))
    raise typer.Exit(1 if report["errors"] else 0)


def main() -> None:
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
