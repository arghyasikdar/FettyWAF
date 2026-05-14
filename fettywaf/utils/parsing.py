"""CLI parsing utilities."""

from __future__ import annotations


def parse_key_value_pairs(values: list[str] | None) -> dict[str, str]:
    """Parse repeated KEY=VALUE or Header: value strings into a dictionary."""

    parsed: dict[str, str] = {}
    for value in values or []:
        if ":" in value:
            key, item = value.split(":", 1)
        elif "=" in value:
            key, item = value.split("=", 1)
        else:
            raise ValueError(f"Expected KEY=VALUE or Header: value, got {value!r}")
        parsed[key.strip()] = item.strip()
    return parsed

