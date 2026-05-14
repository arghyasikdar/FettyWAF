"""Typer CLI application for FettyWAF."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from fettywaf.core import FettyWAFEngine
from fettywaf.models.http import RequestProfile
from fettywaf.output import RichReportRenderer, report_to_json, write_json_report
from fettywaf.utils import parse_key_value_pairs

app = typer.Typer(
    name="fettywaf",
    help="Modern WAF, CDN, and anti-bot fingerprinting for security research.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


@app.command()
def main(
    target: Annotated[str, typer.Argument(help="Target URL to fingerprint.")],
    json_output: Annotated[bool, typer.Option("--json", help="Print JSON instead of Rich output.")] = False,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write JSON report to file.")] = None,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Show raw HTTP sample details.")] = False,
    http2: Annotated[bool, typer.Option("--http2/--no-http2", help="Enable HTTP/2 negotiation.")] = True,
    follow_redirects: Annotated[
        bool,
        typer.Option("--follow-redirects", help="Follow redirect chains during collection."),
    ] = False,
    proxy: Annotated[str | None, typer.Option("--proxy", help="HTTP(S) proxy URL.")] = None,
    headers: Annotated[
        list[str] | None,
        typer.Option("--headers", "-H", help="Custom header, e.g. 'X-Test: value'."),
    ] = None,
    cookies: Annotated[
        list[str] | None,
        typer.Option("--cookies", "-C", help="Cookie pair, e.g. session=abc."),
    ] = None,
    tls: Annotated[bool, typer.Option("--tls", help="Collect TLS negotiation metadata.")] = False,
    threads: Annotated[int, typer.Option("--threads", min=1, max=50, help="Concurrent samples.")] = 5,
    timeout: Annotated[float, typer.Option("--timeout", min=1.0, help="Request timeout in seconds.")] = 10.0,
) -> None:
    """Run a FettyWAF intelligence scan."""

    try:
        profile = RequestProfile(
            url=target,
            timeout=timeout,
            follow_redirects=follow_redirects,
            http2=http2,
            proxy=proxy,
            headers=parse_key_value_pairs(headers),
            cookies=parse_key_value_pairs(cookies),
            tls=tls,
            concurrency=threads,
            samples=max(3, min(threads, 6)),
        )
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    report = asyncio.run(_run_scan(profile))
    if output:
        write_json_report(report, output)
        console.print(f"[green]Wrote JSON report to[/green] {output}")
    if json_output:
        console.print_json(report_to_json(report))
    else:
        RichReportRenderer(console).render(report, verbose=verbose)


async def _run_scan(profile: RequestProfile):
    """Run the scan with a Rich progress indicator."""

    engine = FettyWAFEngine(profile)
    with Progress(
        SpinnerColumn(style="cyan"),
        TextColumn("[bold cyan]Collecting and correlating intelligence..."),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        progress.add_task("scan", total=None)
        return await engine.scan()


if __name__ == "__main__":
    app()
