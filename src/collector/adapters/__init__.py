"""Adapter registration.

Importing this package registers every built-in adapter.  The first release
covers GitHub, GitLab, direct links, JSON APIs, APT, RPM, Electron feeds, HTML,
Playwright, nvchecker version detection and reviewed custom collectors.
"""

from collector.adapters import (  # noqa: F401  (import side effects register adapters)
    apt_repo,
    custom_adapter,
    direct,
    electron,
    github,
    gitlab,
    html,
    json_api,
    nvchecker_source,
    playwright,
    rpm_repo,
)
from collector.adapters.base import Adapter, SourceContext, get_adapter, registered_kinds

__all__ = ["Adapter", "SourceContext", "get_adapter", "registered_kinds"]
