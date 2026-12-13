"""Registry for reviewed, application-specific collectors.

Collectors are referenced by name from YAML; arbitrary import paths are never
accepted, so a compromised rule file cannot load arbitrary code.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable

from collector.config.schema import CustomSource
from collector.errors import ConfigError
from collector.models import Artifact

logger = logging.getLogger(__name__)

CustomFetcher = Callable[["object", CustomSource], Awaitable[list[Artifact]]]

_REGISTRY: dict[str, CustomFetcher] = {}


def register_collector(name: str) -> Callable[[CustomFetcher], CustomFetcher]:
    if not name or not name.replace("-", "").replace("_", "").replace(".", "").isalnum():
        raise ValueError(f"invalid custom collector name {name!r}")

    def decorator(fetcher: CustomFetcher) -> CustomFetcher:
        if name in _REGISTRY:
            raise RuntimeError(f"custom collector {name!r} is already registered")
        _REGISTRY[name] = fetcher
        logger.debug("registered custom collector %s", name)
        return fetcher

    return decorator


def get_collector(name: str) -> CustomFetcher:
    try:
        return _REGISTRY[name]
    except KeyError as exc:
        raise ConfigError(
            f"custom collector {name!r} is not registered; reviewed collectors must be added in "
            "collector/adapters/custom/"
        ) from exc


def collector_names() -> tuple[str, ...]:
    return tuple(sorted(_REGISTRY))
