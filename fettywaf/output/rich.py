"""Rich terminal rendering for FettyWAF."""

from __future__ import annotations

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.progress_bar import ProgressBar
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from fettywaf.models.finding import ProviderFingerprint, ScanReport


class RichReportRenderer:
    """Render intelligence reports using a modern dark terminal aesthetic."""

    def __init__(self, console: Console | None = None) -> None:
        self.console = console or Console()

    def render(self, report: ScanReport, verbose: bool = False) -> None:
        """Print the full report."""

        self._banner(report)
        self._provider_summary(report)
        self._protection_tree(report)
        self._findings_table(report)
        if report.anomalies:
            self._anomalies(report)
        if report.tls:
            self._tls(report)
        if verbose:
            self._snapshots(report)

    def _banner(self, report: ScanReport) -> None:
        title = Text("FettyWAF Intelligence", style="bold cyan")
        subtitle = Text(f"Target: {report.target}", style="white")
        self.console.print(Panel(Group(title, subtitle), border_style="cyan", box=box.ROUNDED))

    def _provider_summary(self, report: ScanReport) -> None:
        table = Table(title="Provider Confidence", box=box.SIMPLE_HEAVY, show_lines=False)
        table.add_column("Provider", style="bold white")
        table.add_column("Confidence", justify="right")
        table.add_column("Meter", width=24)
        table.add_column("Evidence")
        for provider in report.providers or []:
            table.add_row(
                provider.provider,
                f"{provider.confidence}%",
                ProgressBar(total=100, completed=provider.confidence, width=22),
                ", ".join(sorted({match.source.value for match in provider.matched_indicators})),
            )
        if not report.providers:
            table.add_row("Unknown", "0%", ProgressBar(total=100, completed=0, width=22), "none")
        self.console.print(table)

    def _protection_tree(self, report: ScanReport) -> None:
        root = Tree("[bold cyan]Detected Protections[/bold cyan]")
        for provider in report.providers:
            branch = root.add(f"[bold]{provider.provider}[/bold] [{provider.confidence}%]")
            categories = sorted({category.value.replace("_", " ") for category in provider.categories})
            for category in categories:
                category_branch = branch.add(f"[magenta]{category}[/magenta]")
                for match in provider.matched_indicators:
                    if match.category.value.replace("_", " ") == category:
                        category_branch.add(f"{match.name} [dim]({match.source.value})[/dim]")
        if report.anomalies:
            anomaly_branch = root.add("[yellow]behavioral anomalies[/yellow]")
            for anomaly in report.anomalies:
                anomaly_branch.add(anomaly)
        self.console.print(root)

    def _findings_table(self, report: ScanReport) -> None:
        table = Table(title="Findings", box=box.MINIMAL_DOUBLE_HEAD)
        table.add_column("Severity", style="bold")
        table.add_column("Category")
        table.add_column("Confidence", justify="right")
        table.add_column("Finding")
        table.add_column("Indicators")
        for finding in report.findings:
            table.add_row(
                finding.severity.value.upper(),
                finding.category.value,
                f"{finding.confidence}%",
                finding.title,
                ", ".join(finding.indicators[:5]),
            )
        self.console.print(table)

    def _anomalies(self, report: ScanReport) -> None:
        table = Table(title="Behavioral Response Analysis", box=box.SIMPLE)
        table.add_column("Observation", style="yellow")
        for anomaly in report.anomalies:
            table.add_row(anomaly)
        self.console.print(table)

    def _tls(self, report: ScanReport) -> None:
        table = Table(title="TLS / ALPN", box=box.SIMPLE)
        table.add_column("Field", style="cyan")
        table.add_column("Value")
        for key, value in report.tls.items():
            table.add_row(key, value)
        self.console.print(table)

    def _snapshots(self, report: ScanReport) -> None:
        table = Table(title="HTTP Samples", box=box.SIMPLE)
        table.add_column("Status", justify="right")
        table.add_column("Version")
        table.add_column("Elapsed", justify="right")
        table.add_column("URL")
        table.add_column("Error")
        for snapshot in report.snapshots:
            table.add_row(
                str(snapshot.status_code),
                snapshot.http_version,
                f"{snapshot.elapsed_ms:.1f} ms",
                snapshot.url,
                snapshot.error or "",
            )
        self.console.print(table)


def summarize_top_provider(provider: ProviderFingerprint | None) -> str:
    """Return a compact summary string for automation or logs."""

    if provider is None:
        return "No provider confidently identified."
    return f"{provider.provider} ({provider.confidence}%)"

