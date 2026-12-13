"""Loading and validating per-application YAML rules."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from collector.config.schema import AppRule
from collector.errors import ConfigError, RulesetError

LOGGER = logging.getLogger(__name__)

_MAX_RULE_BYTES = 1024 * 1024


class _UniqueKeyLoader(yaml.SafeLoader):
    """Reject duplicated mapping keys instead of silently overwriting them."""


def _construct_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


@dataclass(frozen=True, slots=True)
class RuleIssue:
    file: Path
    app_id: str | None
    message: str

    def __str__(self) -> str:
        label = self.app_id or self.file.name
        return f"{self.file}: [{label}] {self.message}"


@dataclass(frozen=True, slots=True)
class RuleSet:
    apps: tuple[AppRule, ...]
    paths: dict[str, Path]

    def __len__(self) -> int:
        return len(self.apps)

    def get(self, app_id: str) -> AppRule | None:
        for app in self.apps:
            if app.id == app_id:
                return app
        return None

    def path_of(self, app_id: str) -> Path | None:
        return self.paths.get(app_id)

    @property
    def ids(self) -> tuple[str, ...]:
        return tuple(app.id for app in self.apps)


def _format_validation_error(exc: ValidationError) -> str:
    messages: list[str] = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"])
        prefix = f"{location}: " if location else ""
        messages.append(f"{prefix}{error['msg']}")
    return "; ".join(messages)


class RuleLoader:
    """Reads ``config/apps/**/*.yaml``; no application-specific Python required."""

    def __init__(self, apps_dir: Path) -> None:
        self._apps_dir = apps_dir

    @property
    def apps_dir(self) -> Path:
        return self._apps_dir

    def _rule_files(self) -> list[Path]:
        if not self._apps_dir.is_dir():
            raise RulesetError(f"rules directory does not exist: {self._apps_dir}")
        files = sorted(
            path
            for pattern in ("*.yaml", "*.yml")
            for path in self._apps_dir.rglob(pattern)
            if path.is_file()
        )
        if not files:
            raise RulesetError(f"no YAML rules found under {self._apps_dir}")
        return files

    def load_file(self, path: Path) -> AppRule:
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise ConfigError(f"cannot stat rule file {path}: {exc}") from exc
        if size > _MAX_RULE_BYTES:
            raise ConfigError(f"rule file {path} exceeds {_MAX_RULE_BYTES} bytes")
        try:
            raw = yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
        except yaml.YAMLError as exc:
            raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
        except UnicodeDecodeError as exc:
            raise ConfigError(f"rule file {path} is not valid UTF-8: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError(f"rule file {path} must contain a YAML mapping")
        raw.setdefault("id", path.stem)
        try:
            rule = AppRule.model_validate(raw)
        except ValidationError as exc:
            raise ConfigError(f"invalid rule {path}: {_format_validation_error(exc)}") from exc
        if rule.id != path.stem:
            raise ConfigError(
                f"rule {path} declares id {rule.id!r} but the filename stem is {path.stem!r}; "
                "keep one file per application named <app_id>.yaml"
            )
        return rule

    def issues(self) -> list[RuleIssue]:
        issues: list[RuleIssue] = []
        seen: dict[str, Path] = {}
        if not self._apps_dir.is_dir():
            return [RuleIssue(self._apps_dir, None, "rules directory does not exist")]
        files = [
            path
            for pattern in ("*.yaml", "*.yml")
            for path in self._apps_dir.rglob(pattern)
            if path.is_file()
        ]
        if not files:
            return [RuleIssue(self._apps_dir, None, "no YAML rules found")]
        for path in sorted(files):
            try:
                rule = self.load_file(path)
            except ConfigError as exc:
                issues.append(RuleIssue(path, None, str(exc).replace(f"invalid rule {path}: ", "")))
                continue
            if rule.id in seen:
                issues.append(
                    RuleIssue(path, rule.id, f"duplicate application id also defined in {seen[rule.id]}")
                )
                continue
            seen[rule.id] = path
        return issues

    def load_all(self) -> RuleSet:
        issues = self.issues()
        if issues:
            raise RulesetError("rule validation failed:\n" + "\n".join(f"  - {issue}" for issue in issues))
        files = self._rule_files()
        apps: list[AppRule] = []
        paths: dict[str, Path] = {}
        for path in files:
            rule = self.load_file(path)
            apps.append(rule)
            paths[rule.id] = path
        return RuleSet(apps=tuple(apps), paths=paths)

    def load_app(self, app_id: str) -> AppRule:
        direct = [self._apps_dir / f"{app_id}.yaml", self._apps_dir / f"{app_id}.yml"]
        for candidate in direct:
            if candidate.is_file():
                rule = self.load_file(candidate)
                if rule.id != app_id:
                    raise ConfigError(f"rule file {candidate} defines {rule.id!r}, not {app_id!r}")
                return rule
        for path in self._rule_files():
            if path.stem == app_id:
                return self.load_file(path)
        raise ConfigError(f"no YAML rule found for application {app_id!r} under {self._apps_dir}")
