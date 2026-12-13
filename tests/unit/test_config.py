"""YAML rule schema validation and loader behaviour."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from collector.config.loader import RuleLoader
from collector.config.schema import AppRule
from collector.errors import ConfigError, RulesetError
from collector.models import DistributionMode, LicenseType, PackageFormat, TargetArch
from tests.support import build_app, mirror_app

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SHIPPED_RULES = PROJECT_ROOT / "config" / "apps"


def _dump(rule: AppRule) -> dict:
    return rule.model_dump(mode="json", exclude_none=True)


def test_valid_rule_defaults() -> None:
    rule = build_app()
    assert rule.id == "sample-app"
    assert rule.distribution is DistributionMode.UPSTREAM
    assert rule.scheme_for(PackageFormat.DEB).value == "dpkg"
    assert rule.check_interval_seconds == 6 * 3600
    assert TargetArch.X86_64 in rule.architectures
    assert rule.ordered_sources()[0].name == "direct"


def test_mirror_requires_documented_permission() -> None:
    with pytest.raises(ValidationError, match="redistribution"):
        build_app(distribution="mirror")


def test_mirror_non_open_source_requires_evidence_and_review() -> None:
    with pytest.raises(ValidationError, match="evidence_url"):
        build_app(
            distribution="mirror",
            license={"type": "proprietary", "spdx": None},
            redistribution={"allowed": True, "basis": "vendor contract"},
        )
    rule = mirror_app(
        license={"type": "proprietary", "spdx": None},
    )
    assert rule.redistribution.allowed
    assert rule.redistribution.reviewed_by == "tests"


def test_mirror_open_source_needs_basis() -> None:
    with pytest.raises(ValidationError, match="basis"):
        build_app(
            distribution="mirror",
            redistribution={"allowed": True},
        )


def test_duplicate_source_names_are_rejected() -> None:
    payload = _dump(build_app())
    payload["sources"] = [payload["sources"][0], dict(payload["sources"][0])]
    with pytest.raises(ValidationError, match="duplicate source name"):
        AppRule.model_validate(payload)


def test_invalid_regex_and_url_are_rejected() -> None:
    with pytest.raises(ValidationError):
        build_app(
            sources=[
                {
                    "name": "direct",
                    "kind": "direct",
                    "url": "https://example.com/app.deb",
                    "match": {"filename": "["},
                }
            ]
        )
    with pytest.raises(ValidationError):
        build_app(website="not-a-url")


def test_direct_source_requires_url_or_template() -> None:
    with pytest.raises(ValidationError):
        build_app(sources=[{"name": "direct", "kind": "direct"}])


def test_direct_version_detection_requires_url() -> None:
    with pytest.raises(ValidationError):
        build_app(
            sources=[
                {
                    "name": "direct",
                    "kind": "direct",
                    "url": "https://example.com/app.deb",
                    "version_regex": r"([0-9.]+)",
                }
            ]
        )


def test_apt_requires_dist_unless_flat() -> None:
    with pytest.raises(ValidationError):
        build_app(
            sources=[
                {
                    "name": "apt",
                    "kind": "apt_repo",
                    "base_url": "https://example.com/apt",
                    "package": "app",
                }
            ]
        )


def test_unknown_fields_and_duplicate_formats_are_rejected() -> None:
    payload = _dump(build_app())
    payload["unexpected"] = True
    with pytest.raises(ValidationError):
        AppRule.model_validate(payload)
    with pytest.raises(ValidationError):
        build_app(formats=["deb", "deb"])


def test_domain_change_review_defaults_to_enabled() -> None:
    assert build_app().domain_change_review_required is True
    assert build_app(release={"review_domain_change": False}).domain_change_review_required is False


def test_allowed_domains_merge_app_and_sources() -> None:
    rule = build_app(
        allow_domains=["cdn.example.com"],
        sources=[
            {
                "name": "direct",
                "kind": "direct",
                "url": "https://downloads.example.com/app.deb",
                "allow_domains": ["downloads.example.com"],
            }
        ],
    )
    assert rule.allowed_domains() == ("cdn.example.com", "downloads.example.com")


def test_loader_rejects_duplicate_yaml_keys(tmp_path: Path) -> None:
    apps = tmp_path / "apps"
    apps.mkdir()
    (apps / "dup.yaml").write_text(
        "schema_version: 1\nid: dup\nname: first\nname: second\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError, match="invalid YAML"):
        RuleLoader(apps).load_file(apps / "dup.yaml")


def test_loader_requires_filename_to_match_id(tmp_path: Path) -> None:
    apps = tmp_path / "apps"
    apps.mkdir()
    (apps / "wrong-name.yaml").write_text(
        yaml.safe_dump(_dump(build_app()), sort_keys=False), encoding="utf-8"
    )
    with pytest.raises(ConfigError, match="filename stem"):
        RuleLoader(apps).load_file(apps / "wrong-name.yaml")


def test_loader_issues_report_invalid_files(tmp_path: Path) -> None:
    apps = tmp_path / "apps"
    apps.mkdir()
    (apps / "broken.yaml").write_text("name: only-a-name\n", encoding="utf-8")
    issues = RuleLoader(apps).issues()
    assert issues and issues[0].file.name == "broken.yaml"
    with pytest.raises(RulesetError):
        RuleLoader(apps).load_all()


def test_loader_roundtrip(tmp_path: Path) -> None:
    apps = tmp_path / "apps"
    apps.mkdir()
    rule = mirror_app()
    (apps / f"{rule.id}.yaml").write_text(
        yaml.safe_dump(_dump(rule), sort_keys=False, allow_unicode=True), encoding="utf-8"
    )
    loaded = RuleLoader(apps).load_app(rule.id)
    assert loaded.id == rule.id
    assert loaded.distribution is DistributionMode.MIRROR
    assert loaded.license.type is LicenseType.OPEN_SOURCE


def test_shipped_rules_validate() -> None:
    loader = RuleLoader(SHIPPED_RULES)
    assert loader.issues() == []
    ruleset = loader.load_all()
    assert len(ruleset) >= 8
    assert "veracrypt" in ruleset.ids
    assert "visual-studio-code" in ruleset.ids
    assert "google-chrome-stable" in ruleset.ids
    assert "wps-office" in ruleset.ids
    for rule in ruleset.apps:
        assert rule.ordered_sources(), rule.id
        for source in rule.ordered_sources():
            assert source.kind in {
                "github_release",
                "gitlab_release",
                "direct",
                "json_api",
                "apt_repo",
                "rpm_repo",
                "electron",
                "html",
                "playwright",
                "nvchecker",
                "custom",
            }
