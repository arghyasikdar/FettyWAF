"""Parsing utility tests."""

from __future__ import annotations

import pytest

from fettywaf.utils import parse_key_value_pairs


def test_parse_headers_and_cookies() -> None:
    """Header and cookie CLI values should parse into dictionaries."""

    assert parse_key_value_pairs(["X-Test: one", "session=abc"]) == {
        "X-Test": "one",
        "session": "abc",
    }


def test_parse_invalid_pair() -> None:
    """Invalid values should fail clearly."""

    with pytest.raises(ValueError):
        parse_key_value_pairs(["broken"])

