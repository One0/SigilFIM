"""Machine-readable JSON reporter for SigilFIM check results.

Why JSON export?
----------------
Security teams often feed FIM results into SIEMs (Splunk, Wazuh, Elastic) or
CI/CD pipelines. Exporting `CheckReport` as deterministic, indented JSON makes
downstream automation effortless.
"""

from __future__ import annotations

from sigilfim.models import CheckReport


def render_json_report(report: CheckReport) -> str:
    """Serialize a CheckReport to a pretty-printed UTF-8 JSON string."""
    return report.model_dump_json(indent=2)
