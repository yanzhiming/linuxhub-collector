"""Architecture-normalisation helpers.

Internally the collector uses canonical names (``x86_64``, ``aarch64``, ``all``,
``loongarch64``, ``riscv64``).  Vendor repositories use distro-specific names
(``amd64`` for Debian, ``noarch`` for RPM), so every boundary converts explicitly.
"""

from __future__ import annotations

from collector.models import PackageFormat, TargetArch

SUPPORTED_ARCHES: frozenset[TargetArch] = frozenset(
    {
        TargetArch.X86_64,
        TargetArch.AARCH64,
        TargetArch.ALL,
        TargetArch.LOONGARCH64,
        TargetArch.RISCV64,
    }
)
RESERVED_ARCHES: frozenset[TargetArch] = frozenset({TargetArch.LOONGARCH64, TargetArch.RISCV64})

_ALIASES: dict[str, TargetArch] = {
    "amd64": TargetArch.X86_64,
    "x86_64": TargetArch.X86_64,
    "x86-64": TargetArch.X86_64,
    "x64": TargetArch.X86_64,
    "64bit": TargetArch.X86_64,
    "64-bit": TargetArch.X86_64,
    "intel64": TargetArch.X86_64,
    "arm64": TargetArch.AARCH64,
    "aarch64": TargetArch.AARCH64,
    "armv8": TargetArch.AARCH64,
    "all": TargetArch.ALL,
    "any": TargetArch.ALL,
    "noarch": TargetArch.ALL,
    "independent": TargetArch.ALL,
    "loongarch64": TargetArch.LOONGARCH64,
    "loong64": TargetArch.LOONGARCH64,
    "riscv64": TargetArch.RISCV64,
    "risc-v64": TargetArch.RISCV64,
}

_DEB_NAMES: dict[TargetArch, str] = {
    TargetArch.X86_64: "amd64",
    TargetArch.AARCH64: "arm64",
    TargetArch.ALL: "all",
    TargetArch.LOONGARCH64: "loongarch64",
    TargetArch.RISCV64: "riscv64",
}

_RPM_NAMES: dict[TargetArch, str] = {
    TargetArch.X86_64: "x86_64",
    TargetArch.AARCH64: "aarch64",
    TargetArch.ALL: "noarch",
    TargetArch.LOONGARCH64: "loongarch64",
    TargetArch.RISCV64: "riscv64",
}


def normalize_arch(raw: str | None) -> TargetArch | None:
    """Map a vendor architecture string to the canonical name (or ``None``)."""
    if not raw:
        return None
    cleaned = raw.strip().lower().replace(" ", "")
    # Common vendor variants such as ``linux-amd64`` / ``linux-x64`` / ``.x86_64``.
    cleaned = cleaned.removeprefix("linux-").removeprefix("linux_").lstrip(".")
    return _ALIASES.get(cleaned)


def require_arch(raw: str | None, *, context: str = "") -> TargetArch:
    arch = normalize_arch(raw)
    if arch is None:
        suffix = f" ({context})" if context else ""
        raise ValueError(f"unsupported architecture {raw!r}{suffix}")
    return arch


def format_arch(arch: TargetArch, package_format: PackageFormat) -> str:
    """Return the native architecture spelling for a package format."""
    mapping = _DEB_NAMES if package_format is PackageFormat.DEB else _RPM_NAMES
    return mapping[arch]


def is_reserved(arch: TargetArch) -> bool:
    return arch in RESERVED_ARCHES
