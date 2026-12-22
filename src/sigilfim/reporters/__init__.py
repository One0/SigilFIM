"""Output reporters for SigilFIM (JSON and standalone interactive HTML)."""

from sigilfim.reporters.html_reporter import render_html_report
from sigilfim.reporters.json_reporter import render_json_report

__all__ = ["render_html_report", "render_json_report"]
