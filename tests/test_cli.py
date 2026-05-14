"""CLI tests."""

from __future__ import annotations

from typer.testing import CliRunner

from fettywaf.cli.app import app


def test_cli_help() -> None:
    """CLI should expose the FettyWAF command surface."""

    result = CliRunner().invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "fettywaf" in result.output.lower()
    assert "--json" in result.output
    assert "--http2" in result.output

