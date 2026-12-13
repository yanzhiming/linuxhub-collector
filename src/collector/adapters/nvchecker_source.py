"""Version detection via nvchecker, followed by a template-built download URL.

nvchecker is executed as a subprocess with a generated TOML file.  Only a safe
subset of nvchecker source plugins is accepted; the ``cmd`` source (arbitrary
command execution) is explicitly rejected.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Final

from collector.adapters.base import Adapter, SourceContext, register
from collector.adapters.helpers import (
    apply_match_rules,
    infer_arch_from_name,
    make_artifact,
)
from collector.config.schema import NvcheckerSource
from collector.errors import SourceError, SourceUnavailable
from collector.models import Artifact, SourceKind, TargetArch
from collector.util.arch import format_arch
from collector.util.urls import filename_from_url, render_template

_ALLOWED_SOURCE_TYPES: Final = frozenset(
    {"github", "gitlab", "regex", "httpheader", "pypi", "npm", "cratesio", "manual"}
)
_SETTING_KEY_RE = re.compile(r"^[A-Za-z0-9_]+$")
_ENTRY_NAME: Final = "__collector__"
_TIMEOUT_SECONDS: Final = 180


def _toml_scalar(value: str | int | bool) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return json.dumps(value, ensure_ascii=False)


def _build_toml(source: NvcheckerSource) -> str:
    if source.source_type not in _ALLOWED_SOURCE_TYPES:
        raise SourceError(
            f"nvchecker source_type {source.source_type!r} is not allowed; "
            f"permitted: {', '.join(sorted(_ALLOWED_SOURCE_TYPES))}"
        )
    lines = [f"[{_ENTRY_NAME}]", f"source = {json.dumps(source.source_type)}"]
    for key, value in source.settings.items():
        if not _SETTING_KEY_RE.match(key) or key == "source":
            raise SourceError(f"invalid nvchecker setting name {key!r}")
        lines.append(f"{key} = {_toml_scalar(value)}")
    return "\n".join(lines) + "\n"


class NvcheckerAdapter(Adapter):
    kind = SourceKind.NVCHECKER

    async def _run_nvchecker(self, source: NvcheckerSource) -> str:
        with tempfile.TemporaryDirectory(prefix="linuxhub-nvchecker-") as tmp:
            directory = Path(tmp)
            config_path = directory / "nvchecker.toml"
            config_path.write_text(_build_toml(source), encoding="utf-8")
            environment = {
                **os.environ,
                "XDG_CACHE_HOME": str(directory / "cache"),
                "XDG_CONFIG_HOME": str(directory / "config"),
                "PYTHONUNBUFFERED": "1",
            }
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "nvchecker",
                "-c",
                str(config_path),
                "-e",
                _ENTRY_NAME,
                "--logger",
                "json",
                "--json-log-fd",
                "1",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=environment,
            )
            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(), timeout=_TIMEOUT_SECONDS
                )
            except TimeoutError as exc:
                process.kill()
                await process.wait()
                raise SourceUnavailable("nvchecker timed out") from exc
        if process.returncode != 0:
            detail = stderr.decode("utf-8", errors="replace").strip().splitlines()
            raise SourceUnavailable(
                f"nvchecker exited with {process.returncode}: {detail[-1] if detail else 'no stderr'}"
            )
        version: str | None = None
        for line in stdout.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("name") != _ENTRY_NAME:
                continue
            candidate = event.get("version")
            if isinstance(candidate, str) and candidate not in {"", "None"}:
                version = candidate
        if not version:
            raise SourceUnavailable("nvchecker returned no version for the configured source")
        return version

    async def fetch(self, ctx: SourceContext, source: NvcheckerSource) -> list[Artifact]:
        version = await self._run_nvchecker(source)
        templates = [source.url_template, source.filename_template or ""]
        artifacts: list[Artifact] = []
        if any("{arch}" in template for template in templates):
            for arch in ctx.app.architectures:
                artifacts.append(self._build(ctx, source, version, arch))
        else:
            artifacts.append(self._build(ctx, source, version, source.default_arch))
        usable = [artifact for artifact in artifacts if artifact is not None]
        return apply_match_rules(
            ctx.app, source, usable, logger=ctx.logger, max_candidates=ctx.max_candidates
        )

    def _build(
        self,
        ctx: SourceContext,
        source: NvcheckerSource,
        version: str,
        arch: TargetArch | None,
    ) -> Artifact | None:
        values = {
            "version": version,
            "app_id": ctx.app.id,
            "arch": format_arch(arch, source.format) if arch else "",
        }
        url = render_template(source.url_template, values)
        filename = (
            render_template(source.filename_template, values)
            if source.filename_template
            else filename_from_url(url)
        )
        if "{" in url:
            raise SourceError(f"nvchecker URL template has unresolved placeholders: {url}")
        return make_artifact(
            version=version,
            url=url,
            filename=filename,
            package_format=source.format,
            arch=arch or infer_arch_from_name(filename),
            source_name=source.name,
            metadata={"nvchecker": source.source_type},
        )


register(NvcheckerAdapter())
