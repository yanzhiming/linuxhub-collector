"""CLI surface: validate, version and argument validation (no network)."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from collector import __version__
from collector.cli import app

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = PROJECT_ROOT / "config"
RUNNER = CliRunner()


def _output(result) -> str:
    return result.output + getattr(result, "stderr", "")


def _env(monkeypatch, config_dir: Path) -> None:
    monkeypatch.setenv("LINUXHUB_ENV", "development")
    monkeypatch.setenv("LINUXHUB_CONFIG_DIR", str(config_dir))
    monkeypatch.setenv("LINUXHUB_LOG_FORMAT", "console")
    monkeypatch.setenv("LINUXHUB_COS_ENABLED", "false")


def test_version_option() -> None:
    result = RUNNER.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_collect_requires_exactly_one_mode() -> None:
    result = RUNNER.invoke(app, ["collect"])
    assert result.exit_code == 2


def test_collect_rejects_two_modes() -> None:
    result = RUNNER.invoke(app, ["collect", "--due", "--all"])
    assert result.exit_code == 2


def test_validate_shipped_rules(monkeypatch, tmp_path: Path) -> None:
    _env(monkeypatch, CONFIG_DIR)
    monkeypatch.chdir(tmp_path)
    result = RUNNER.invoke(app, ["validate"])
    assert result.exit_code == 0, _output(result)
    assert "OK:" in result.output
    assert "rule(s) validated" in result.output


def test_validate_reports_broken_rule(monkeypatch, tmp_path: Path) -> None:
    apps = tmp_path / "config" / "apps"
    apps.mkdir(parents=True)
    (apps / "broken.yaml").write_text("name: broken\n", encoding="utf-8")
    _env(monkeypatch, tmp_path / "config")
    monkeypatch.chdir(tmp_path)
    result = RUNNER.invoke(app, ["validate"])
    assert result.exit_code == 1
    assert "problem(s) found" in _output(result)


def test_discover_requires_one_target() -> None:
    result = RUNNER.invoke(app, ["discover"])
    assert result.exit_code == 2
