"""Adapter interfaces and registry."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from typing import ClassVar

from collector.config.schema import AppRule, SourceRule
from collector.errors import ConfigError
from collector.http.client import HttpSession
from collector.models import Artifact, SourceKind
from collector.settings import Settings


@dataclass(slots=True)
class SourceContext:
    """Runtime dependencies handed to every adapter."""

    app: AppRule
    http: HttpSession
    settings: Settings
    logger: logging.Logger
    max_candidates: int = 500


class Adapter(ABC):
    kind: ClassVar[SourceKind]

    @abstractmethod
    async def fetch(self, ctx: SourceContext, source: SourceRule) -> list[Artifact]:
        """Return raw candidates; shared filtering happens in ``apply_match_rules``."""

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<{type(self).__name__} kind={self.kind}>"


_REGISTRY: dict[SourceKind, Adapter] = {}


def register(adapter: Adapter) -> Adapter:
    if adapter.kind in _REGISTRY:
        raise RuntimeError(f"adapter already registered for {adapter.kind}")
    _REGISTRY[adapter.kind] = adapter
    return adapter


def get_adapter(kind: SourceKind) -> Adapter:
    try:
        return _REGISTRY[kind]
    except KeyError as exc:
        raise ConfigError(f"no adapter registered for source kind {kind}") from exc


def registered_kinds() -> Iterable[SourceKind]:
    return tuple(_REGISTRY)
