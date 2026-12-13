"""Parser for Debian control (deb822) stanzas."""

from __future__ import annotations


def parse_deb822(text: str) -> list[dict[str, str]]:
    """Parse control-file stanzas, including folded continuation lines."""
    stanzas: list[dict[str, str]] = []
    current: dict[str, str] = {}
    last_key: str | None = None
    for line in text.splitlines():
        if not line.strip():
            if current:
                stanzas.append(current)
                current = {}
                last_key = None
            continue
        if line[0] in " \t":
            if last_key:
                current[last_key] = f"{current[last_key]}\n{line.strip()}".strip()
            continue
        key, separator, value = line.partition(":")
        if not separator:
            continue
        key = key.strip()
        current[key] = value.strip()
        last_key = key
    if current:
        stanzas.append(current)
    return stanzas
