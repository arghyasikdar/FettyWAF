"""Output exports."""

from fettywaf.output.json import report_to_json, write_json_report
from fettywaf.output.rich import RichReportRenderer

__all__ = ["RichReportRenderer", "report_to_json", "write_json_report"]

